;;;; ecmont.lisp — P-256 / P-384 point arithmetic on FIXNUM limbs (Montgomery form).
;;;;
;;;; The group operations in ecdsa.lisp are written on CL bignums: every field
;;;; multiply is a bignum `*' and a bignum `mod'.  That is the right shape where
;;;; bignums are native (SBCL: a verify is milliseconds) and ruinous where they
;;;; are not -- on modus a 256-bit multiply-and-reduce costs ~0.4 ms, so one
;;;; P-256 verify took ~2 s, a certificate chain ~16 s, and servers hung up on
;;;; the TLS connection before the client had finished checking who they were.
;;;;
;;;; Here a field element is a simple-vector of N limbs of 28 bits (N = 10 for
;;;; P-256, 14 for P-384), kept in Montgomery form (a*R mod p, R = 2^(28N)).
;;;; Every intermediate is a fixnum on any implementation with >= 60-bit
;;;; fixnums: a limb product is < 2^56 and the CIOS accumulator adds at most
;;;; two of them plus a carry.  On 31-bit fixnums the limbs are 26 bits and
;;;; products come in halves (see %ECM-MAC).  The point formulas are exactly ecdsa.lisp's
;;;; (EFD dbl-2001-b / madd-2007-bl, a = -3); only the field arithmetic moved.
;;;; *EC-FAST-P* selects this path; ecdsa.lisp's bignum path stays the
;;;; reference it is tested against.

(in-package #:seal)

(defconstant +ecm-bits+ #-modus-limb26 28 #+modus-limb26 26)
(defconstant +ecm-mask+ (1- (ash 1 +ecm-bits+)))

;;; Where a fixnum is 31 bits (:MODUS-LIMB26: i386, arm32, ppc32, riscv32, 68k), a 28-bit limb
;;; product is a bignum.  There the limbs are 26 bits (10 for P-256, 15 for P-384) and each
;;; product is taken in two halves by the MUL26LO / MUL26HI intrinsics (one 32x32->64 multiply
;;; each: bits [0,26) and bits 26 and up, both fixnums), as natrium's fe25519-26.lisp does.
;;; The CIOS accumulator then adds a limb, a low half and a carry (< 3*2^26), and the carry is
;;; a high half plus a few bits.  Elsewhere a product is one fixnum and is split by LOGAND/ASH.
#+(and modus-limb26 (not modus))
(progn                                  ; the intrinsics, for testing this path on a host Lisp
  (declaim (inline mul26lo mul26hi))
  (defun mul26lo (a b) (logand (* a b) #x3FFFFFF))
  (defun mul26hi (a b) (ash (* a b) -26)))

(defmacro %ecm-mac (out acc a b c)
  "OUT := the low limb of ACC + A*B + C, C := its carry (OUT, C places; A, B evaluated twice
on 31-bit fixnums).  No multiple values: on modus a VALUES pair costs more than the sum."
  #+modus-limb26
  `(let ((s (+ ,acc (mul26lo ,a ,b) ,c)))
     (setf ,out (logand s +ecm-mask+) ,c (+ (mul26hi ,a ,b) (ash s (- +ecm-bits+)))))
  #-modus-limb26
  `(let ((s (+ ,acc (* ,a ,b) ,c)))
     (setf ,out (logand s +ecm-mask+) ,c (ash s (- +ecm-bits+)))))

(defparameter *ec-fast-p* #+sbcl nil #-sbcl t
  "Use the fixnum-limb Montgomery path for ECDSA verification.  Off on SBCL,
   whose native bignums are already fast; on everywhere else.")

(defstruct (ecm-field (:conc-name ecm-))
  n            ; limb count
  p            ; the prime, as an integer
  p-limbs      ; the prime, as limbs
  pinv         ; -p^-1 mod 2^28
  r2           ; R^2 mod p, as limbs (NOT Montgomery form -- used to enter it)
  one          ; R mod p, as limbs (1 in Montgomery form)
  (mulf nil)   ; a MUL / ADD / SUB of this prime's own, if %ECM-DEFINE-PRIME-OPS made one
  (addf nil)
  (subf nil))

(defun %ecm-int->limbs (x n)
  (let ((v (make-array n)))
    (dotimes (i n v)
      (setf (svref v i) (logand (ash x (- (* i +ecm-bits+))) +ecm-mask+)))))

(defun %ecm-limbs->int (v)
  (let ((x 0))
    (loop for i from (1- (length v)) downto 0
          do (setf x (+ (ash x +ecm-bits+) (svref v i))))
    x))

(defvar *ecm-prime-ops* nil "((P MUL ADD SUB) ...): the names of unrolled operations by prime (see
%ECM-DEFINE-PRIME-OPS below), or NIL.")

(defun %ecm-make-field (p)
  (let* ((n (ceiling (integer-length p) +ecm-bits+))
         (r (ash 1 (* n +ecm-bits+)))
         ;; -p^-1 mod 2^bits by Newton iteration on the low limb (bignums on 31-bit fixnums: once per field)
         (p0 (logand p +ecm-mask+))
         (inv 1))
    (dotimes (i 6) (setf inv (logand (* inv (- 2 (* p0 inv))) +ecm-mask+)))
    (make-ecm-field :n n :p p :p-limbs (%ecm-int->limbs p n)
                    :mulf (second (assoc p *ecm-prime-ops*))
                    :addf (third (assoc p *ecm-prime-ops*))
                    :subf (fourth (assoc p *ecm-prime-ops*))
                    :pinv (logand (- inv) +ecm-mask+)
                    :r2 (%ecm-int->limbs (mod (* r r) p) n)
                    :one (%ecm-int->limbs (mod r p) n))))

(defvar *ecm-fields* nil)
#+modus ; per computation on modus: threads and actors share no state
(let ((reg (find-symbol "REGISTER-PER-COMPUTATION-SPECIAL" "COMMON-LISP-USER")))
  (when (and reg (fboundp reg)) (funcall reg '*ecm-fields*)))
(defun %ecm-field-for (p)
  (or (cdr (assoc p *ecm-fields*))
      (let ((f (%ecm-make-field p)))
        (push (cons p f) *ecm-fields*)
        f)))

(defun %ecm-geq-p (a p-limbs n)
  "A >= P, both N-limb little-endian."
  (loop for i from (1- n) downto 0
        do (let ((x (svref a i)) (y (svref p-limbs i)))
             (cond ((> x y) (return-from %ecm-geq-p t))
                   ((< x y) (return-from %ecm-geq-p nil)))))
  t)

(defun %ecm-sub-p-in-place (a p-limbs n)
  (let ((borrow 0))
    (dotimes (i n a)
      (let ((d (- (svref a i) (svref p-limbs i) borrow)))
        (if (< d 0)
            (setf (svref a i) (+ d (ash 1 +ecm-bits+)) borrow 1)
            (setf (svref a i) d borrow 0))))))

(defun %ecm-mul-generic (f a b)
  "Montgomery product a*b*R^-1 mod p (CIOS), fully reduced."
  (let* ((n (ecm-n f)) (p (ecm-p-limbs f)) (pinv (ecm-pinv f))
         (tt (make-array (+ n 2) :initial-element 0)))
    (dotimes (i n)
      (let ((bi (svref b i)) (c 0))
        (dotimes (j n)
          (let ((aj (svref a j)))
            (%ecm-mac (svref tt j) (svref tt j) aj bi c)))
        (let ((s (+ (svref tt n) c)))
          (setf (svref tt n) (logand s +ecm-mask+)
                (svref tt (1+ n)) (+ (svref tt (1+ n)) (ash s (- +ecm-bits+))))))
      (let* ((m #+modus-limb26 (mul26lo (svref tt 0) pinv)
                #-modus-limb26 (logand (* (svref tt 0) pinv) +ecm-mask+))
             (c 0) (lo 0))
        ;; t0 + m*p0 is 0 mod 2^bits: only its carry is kept
        (let ((p0 (svref p 0))) (%ecm-mac lo (svref tt 0) m p0 c))
        (loop for j from 1 below n
              do (let ((pj (svref p j)))
                   (%ecm-mac (svref tt (1- j)) (svref tt j) m pj c)))
        (let ((s (+ (svref tt n) c)))
          (setf (svref tt (1- n)) (logand s +ecm-mask+)
                (svref tt n) (+ (svref tt (1+ n)) (ash s (- +ecm-bits+)))
                (svref tt (1+ n)) 0))))
    (let ((r (make-array n)))
      (dotimes (i n) (setf (svref r i) (svref tt i)))
      (when (or (plusp (svref tt n)) (%ecm-geq-p r p n))
        (%ecm-sub-p-in-place r p n))
      r)))

(defun %ecm-add-generic (f a b)
  (let* ((n (ecm-n f)) (p (ecm-p-limbs f)) (r (make-array n)) (c 0))
    (dotimes (i n)
      (let ((s (+ (svref a i) (svref b i) c)))
        (setf (svref r i) (logand s +ecm-mask+) c (ash s (- +ecm-bits+)))))
    (when (or (plusp c) (%ecm-geq-p r p n)) (%ecm-sub-p-in-place r p n))
    r))

(defun %ecm-sub-generic (f a b)
  (let* ((n (ecm-n f)) (p (ecm-p-limbs f)) (r (make-array n)) (borrow 0))
    (dotimes (i n)
      (let ((d (- (svref a i) (svref b i) borrow)))
        (if (< d 0)
            (setf (svref r i) (+ d (ash 1 +ecm-bits+)) borrow 1)
            (setf (svref r i) d borrow 0))))
    (when (plusp borrow)                ; went negative: add p back
      (let ((c 0))
        (dotimes (i n)
          (let ((s (+ (svref r i) (svref p i) c)))
            (setf (svref r i) (logand s +ecm-mask+) c (ash s (- +ecm-bits+)))))))
    r))

;;; --- unrolled field operations for one prime -----------------------------------
;;; The generic ADD and SUB above walk the limbs in loops, compare against the prime limb
;;; by limb and branch.  For the NIST primes the limb count and the prime's limbs are
;;; constants, so a macro writes each out in full: limbs in variables, the prime's limbs
;;; as literals, the reduction chosen by a mask.  Six times the generic ones on 32-bit
;;; modus, where a point doubling has thirteen of them to eight products.  The product
;;; stays the CIOS loop: unrolled (n^2 steps, 450 for P-384) it was no faster, and too
;;; big a function for a small machine's in-image compiler (heap exhausted on 64 MB).
;;; inspect/vectors checks these against the generic ones and against the bignum path.

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defun %ecm-syms (prefix n)
    (loop for i below n collect (intern (format nil "~A~D" prefix i) '#:seal))))

(defmacro %ecm-define-prime-ops (prime add sub)
  (let* ((p (eval prime)) (bits +ecm-bits+) (mask (1- (ash 1 bits)))
         (n (ceiling (integer-length p) bits))
         (pl (loop for i below n collect (ldb (byte bits (* i bits)) p)))
         (as (%ecm-syms "A" n)) (ds (%ecm-syms "D" n)))
    (labels ((trial (src)              ; D = SRC - p, BW its final borrow (0/1)
               `(setq ,@(loop for d in ds for x in src for pj in pl
                              append `(s (- ,x ,pj bw) ,d (logand s ,mask) bw (- (ash s ,(- bits)))))))
             (pick (src take)          ; result vector: D where TAKE is 1, SRC where 0
               `(let ((r (make-array ,n)) (msk (- ,take)))
                  (setf ,@(loop for x in src for d in ds for i from 0
                                append `((svref r ,i) (logxor ,x (logand msk (logxor ,x ,d))))))
                  r)))
      `(progn
         (defun ,add (a b)
           ,(format nil "a + b mod ~X, unrolled." p)
           (let (,@(loop for x in as for i from 0 collect `(,x (svref a ,i)))
                 (s 0) (c 0) (bw 0) ,@(loop for d in ds collect `(,d 0)))
             (setq ,@(loop for x in as for i from 0
                           append `(s (+ ,x (svref b ,i) c) ,x (logand s ,mask) c (ash s ,(- bits)))))
             ,(trial as)
             ,(pick as `(logior c (- 1 bw)))))
         (defun ,sub (a b)
           ,(format nil "a - b mod ~X, unrolled." p)
           (let (,@(loop for x in as for i from 0 collect `(,x (svref a ,i)))
                 (s 0) (c 0) (bw 0) (msk 0))
             (setq ,@(loop for x in as for i from 0
                           append `(s (- ,x (svref b ,i) bw) ,x (logand s ,mask) bw (- (ash s ,(- bits))))))
             ;; went negative: add p back (masked), the carry out of the top dropped
             (setq msk (- bw))
             (setq ,@(loop for x in as for pj in pl
                           append `(s (+ ,x (logand msk ,pj) c) ,x (logand s ,mask) c (ash s ,(- bits)))))
             (let ((r (make-array ,n)))
               (setf ,@(loop for x in as for i from 0 append `((svref r ,i) ,x)))
               r)))
         ;; names, not function objects: a later COMPILE (the Palm's payload makes every function
         ;; native after loading) replaces the definition, and an object kept here would be the
         ;; old one, its bytecode since paged out
         (push (list ,p nil ',add ',sub) *ecm-prime-ops*)
         ',add))))

(%ecm-define-prime-ops (- (expt 2 256) (expt 2 224) (- (expt 2 192)) (- (expt 2 96)) 1)
                       %ecm-add-p256 %ecm-sub-p256)
(%ecm-define-prime-ops (- (expt 2 384) (expt 2 128) (expt 2 96) (- (expt 2 32)) 1)
                       %ecm-add-p384 %ecm-sub-p384)

;;; --- the product for primes that are a few powers of two -------------------------
;;; P-256 = 2^256 - 2^224 + 2^192 + 2^96 - 1 and P-384 = 2^384 - 2^128 - 2^96 + 2^32 - 1
;;; are both -1 mod 2^bits, so a Montgomery step's factor m is the low limb as it is, and
;;; m*p is four shifted copies of m: the step adds and subtracts them (its -1 term
;;; cancels the low limb exactly) and multiplies nothing.  The product before it is
;;; taken in columns, as natrium's fe25519-26.lisp does: on 31-bit fixnums each limb
;;; product in halves (MUL26LO / MUL26HI), the low halves and the high halves of a column
;;; summed apart (each < 15*2^26 < 2^30), on 64-bit fixnums each product whole.
;;; BOUNDS: limb k of the 2N-limb sum takes at most two parts of each of the four terms
;;; over the N steps (each part < 2^bits in size, of either sign) on top of its product
;;; limb, so it stays within 9*2^bits < 2^30.  Carries are taken with ASH (floor), so a
;;; limb gone negative passes a borrow up; the result T/R is not negative.

(defun %ecm-product-columns (a b n out)
  "OUT[0..2N-1] := the limbs of A*B (N-limb inputs), each carried to BITS bits."
  (declare (type simple-vector a b out))
  (let ((c 0))
    (dotimes (k (1- (* 2 n)))
      (let ((lo 0) (hi 0))
        (loop for i from (max 0 (- k (1- n))) to (min k (1- n))
              do (let ((x (svref a i)) (y (svref b (- k i))))
                   #+modus-limb26 (setq lo (+ lo (mul26lo x y)) hi (+ hi (mul26hi x y)))
                   #-modus-limb26 (setq lo (+ lo (* x y)))))
        ;; column k: its low halves and the carry's low bits here, its high halves and the
        ;; rest up into column k+1.  Taking only the carry's low bits keeps U below
        ;; (N+1)*2^bits, under 2^30 for N <= 15, so nothing goes to a bignum.
        (let ((u (+ lo (logand c +ecm-mask+))))
          (setf (svref out k) (logand u +ecm-mask+)
                c (+ hi (ash c (- +ecm-bits+)) (ash u (- +ecm-bits+)))))))
    (setf (svref out (1- (* 2 n))) c)
    out))

(eval-when (:compile-toplevel :load-toplevel :execute)
(defun %ecm-product-form (n tsyms)
  "Straight-line code for %ECM-PRODUCT-COLUMNS of A and B (N limbs) into the variables
TSYMS: the column sums written out, for a prime whose product is small enough to unroll."
  (let ((as (%ecm-syms "A" n)) (bs (%ecm-syms "B" n)))
    `(let (,@(loop for x in as for i from 0 collect `(,x (svref a ,i)))
           ,@(loop for x in bs for i from 0 collect `(,x (svref b ,i)))
           (c 0) (u 0))
       (declare (ignorable u))
       ,@(loop for k below (1- (* 2 n))
               for pairs = (loop for i from (max 0 (- k (1- n))) to (min k (1- n))
                                 collect (list (nth i as) (nth (- k i) bs)))
               collect `(let ((lo #+modus-limb26 (+ ,@(loop for (x y) in pairs collect `(mul26lo ,x ,y)))
                                  #-modus-limb26 (+ ,@(loop for (x y) in pairs collect `(* ,x ,y))))
                              (hi #+modus-limb26 (+ ,@(loop for (x y) in pairs collect `(mul26hi ,x ,y)))
                                  #-modus-limb26 0))
                          (setq u (+ lo (logand c +ecm-mask+))
                                ,(nth k tsyms) (logand u +ecm-mask+)
                                c (+ hi (ash c (- +ecm-bits+)) (ash u (- +ecm-bits+))))))
       (setq ,(nth (1- (* 2 n)) tsyms) c)))))

(defmacro %ecm-define-sparse-mul (prime terms name)
  "NAME (A B): the Montgomery product mod PRIME = the sum of sign * 2^bit over TERMS
\(SIGN . BIT) - 1, which must be -1 mod 2^bits."
  (let* ((p (eval prime)) (bits +ecm-bits+) (mask (1- (ash 1 bits)))
         (n (ceiling (integer-length p) bits))
         (ts (%ecm-syms "T" (* 2 n))) (ds (%ecm-syms "D" n))
         (pl (loop for i below n collect (ldb (byte bits (* i bits)) p))))
    (assert (= p (- (reduce #'+ (mapcar (lambda (tm) (* (car tm) (ash 1 (cdr tm)))) terms)) 1)))
    (assert (= (logand p mask) mask))
    `(defun ,name (a b)
       ,(format nil "Montgomery a*b*R^-1 mod ~X: columns, then sparse steps (no products)." p)
       (let ,(if (<= n 10) () `((v (%ecm-product-columns a b ,n (make-array ,(* 2 n))))))
         (let (,@(loop for x in ts for i from 0 collect `(,x ,(if (<= n 10) 0 `(svref v ,i))))
               (m 0) (c 0) (s 0) (bw 0) ,@(loop for d in ds collect `(,d 0)))
           (declare (ignorable s))
           ;; up to 10 limbs (P-256) the product is written out; P-384's 225 products are not
           ,@(when (<= n 10) (list (%ecm-product-form n ts)))
           ,@(loop for i below n
                   append `(;; settle limb i, then m is it, and the -1 term takes it to zero
                            (setq c (ash ,(nth i ts) ,(- bits)) m (logand ,(nth i ts) ,mask)
                                  ,(nth (1+ i) ts) (+ ,(nth (1+ i) ts) c) ,(nth i ts) 0)
                            ,@(loop for (sign . bit) in terms
                                    for off = (floor bit bits) for sh = (mod bit bits)
                                    for k = (+ i off)
                                    for op = (if (plusp sign) '+ '-)
                                    collect (if (zerop sh)
                                                `(setq ,(nth k ts) (,op ,(nth k ts) m))
                                                `(setq ,(nth k ts) (,op ,(nth k ts) (ash (logand m ,(1- (ash 1 (- bits sh)))) ,sh))
                                                       ,@(when (< (1+ k) (* 2 n))
                                                           `(,(nth (1+ k) ts) (,op ,(nth (1+ k) ts) (ash m ,(- (- bits sh)))))))))))
           ;; the upper half is T/R < 2p: settle it, then subtract p if it is not below p
           (setq c 0)
           ,@(loop for x in (subseq ts n)
                   collect `(setq ,x (+ ,x c) c (ash ,x ,(- bits)) ,x (logand ,x ,mask)))
           (setq ,@(loop for d in ds for x in (subseq ts n) for pj in pl
                         append `(s (- ,x ,pj bw) ,d (logand s ,mask) bw (- (ash s ,(- bits))))))
           (let ((r (make-array ,n)) (msk (- (logior c (- 1 bw)))))
             (setf ,@(loop for x in (subseq ts n) for d in ds for i from 0
                           append `((svref r ,i) (logxor ,x (logand msk (logxor ,x ,d))))))
             r))))))

(%ecm-define-sparse-mul (- (expt 2 256) (expt 2 224) (- (expt 2 192)) (- (expt 2 96)) 1)
                        ((1 . 256) (-1 . 224) (1 . 192) (1 . 96)) %ecm-mul-p256)
(%ecm-define-sparse-mul (- (expt 2 384) (expt 2 128) (expt 2 96) (- (expt 2 32)) 1)
                        ((1 . 384) (-1 . 128) (-1 . 96) (1 . 32)) %ecm-mul-p384)
(setf (second (assoc (- (expt 2 256) (expt 2 224) (- (expt 2 192)) (- (expt 2 96)) 1) *ecm-prime-ops*)) '%ecm-mul-p256
      (second (assoc (- (expt 2 384) (expt 2 128) (expt 2 96) (- (expt 2 32)) 1) *ecm-prime-ops*)) '%ecm-mul-p384)

(defvar *work-hook* nil
  "NIL, or a function ECM-MUL calls each time: for a machine that must tend something (a radio's
UART) through a signature check of seconds.")

(defun ecm-mul (f a b)
  "Montgomery product a*b*R^-1 mod p, fully reduced."
  (when *work-hook* (funcall *work-hook*))
  (let ((fn (ecm-mulf f))) (if fn (funcall fn a b) (%ecm-mul-generic f a b))))
(defun ecm-add (f a b)
  (let ((fn (ecm-addf f))) (if fn (funcall fn a b) (%ecm-add-generic f a b))))
(defun ecm-sub (f a b)
  (let ((fn (ecm-subf f))) (if fn (funcall fn a b) (%ecm-sub-generic f a b))))

(defun ecm-zero-p (a) (every #'zerop a))
(defun ecm-to (f x) (ecm-mul f (%ecm-int->limbs (mod x (ecm-p f)) (ecm-n f)) (ecm-r2 f)))
(defun ecm-from (f a)
  (let ((one (make-array (ecm-n f) :initial-element 0)))
    (setf (svref one 0) 1)
    (%ecm-limbs->int (ecm-mul f a one))))

;;; --- Jacobian points, coordinates in Montgomery form -------------------------

(defun ecm-double (f q)
  "EFD dbl-2001-b, a = -3 (ecdsa.lisp JAC-DOUBLE, on limbs)."
  (let ((x1 (svref q 0)) (y1 (svref q 1)) (z1 (svref q 2)))
    (if (or (ecm-zero-p z1) (ecm-zero-p y1))
        (vector (ecm-one f) (ecm-one f) (make-array (ecm-n f) :initial-element 0))
        (let* ((delta (ecm-mul f z1 z1))
               (gamma (ecm-mul f y1 y1))
               (beta (ecm-mul f x1 gamma))
               (t1 (ecm-mul f (ecm-sub f x1 delta) (ecm-add f x1 delta)))
               (alpha (ecm-add f t1 (ecm-add f t1 t1)))
               (beta2 (ecm-add f beta beta))
               (beta4 (ecm-add f beta2 beta2))
               (beta8 (ecm-add f beta4 beta4))
               (x3 (ecm-sub f (ecm-mul f alpha alpha) beta8))
               (yz (ecm-add f y1 z1))
               (z3 (ecm-sub f (ecm-sub f (ecm-mul f yz yz) gamma) delta))
               (g2 (ecm-mul f gamma gamma))
               (g2x2 (ecm-add f g2 g2))
               (g2x4 (ecm-add f g2x2 g2x2))
               (g2x8 (ecm-add f g2x4 g2x4))
               (y3 (ecm-sub f (ecm-mul f alpha (ecm-sub f beta4 x3)) g2x8)))
          (vector x3 y3 z3)))))

(defun ecm-add-affine (f q ax ay)
  "EFD madd-2007-bl (ecdsa.lisp JAC-ADD-AFFINE, on limbs)."
  (let ((z1 (svref q 2)))
    (if (ecm-zero-p z1)
        (vector ax ay (ecm-one f))
        (let* ((x1 (svref q 0)) (y1 (svref q 1))
               (z1z1 (ecm-mul f z1 z1))
               (u2 (ecm-mul f ax z1z1))
               (s2 (ecm-mul f ay (ecm-mul f z1 z1z1)))
               (h (ecm-sub f u2 x1))
               (r (ecm-sub f s2 y1)))
          (cond
            ((ecm-zero-p h)
             (if (ecm-zero-p r)
                 (ecm-double f q)
                 (vector (ecm-one f) (ecm-one f) (make-array (ecm-n f) :initial-element 0))))
            (t (let* ((hh (ecm-mul f h h))
                      (hhh (ecm-mul f h hh))
                      (v (ecm-mul f x1 hh))
                      (x3 (ecm-sub f (ecm-sub f (ecm-mul f r r) hhh) (ecm-add f v v)))
                      (y3 (ecm-sub f (ecm-mul f r (ecm-sub f v x3)) (ecm-mul f y1 hhh)))
                      (z3 (ecm-mul f z1 h)))
                 (vector x3 y3 z3))))))))

(defun ecm-add-jacobian (f q1 q2)
  "EFD add-2007-bl: Q1 + Q2, both Jacobian (no inversion, 11M + 5S)."
  (let ((z1 (svref q1 2)) (z2 (svref q2 2)))
    (cond
      ((ecm-zero-p z1) q2)
      ((ecm-zero-p z2) q1)
      (t (let* ((z1z1 (ecm-mul f z1 z1)) (z2z2 (ecm-mul f z2 z2))
                (u1 (ecm-mul f (svref q1 0) z2z2)) (u2 (ecm-mul f (svref q2 0) z1z1))
                (s1 (ecm-mul f (svref q1 1) (ecm-mul f z2 z2z2)))
                (s2 (ecm-mul f (svref q2 1) (ecm-mul f z1 z1z1)))
                (h (ecm-sub f u2 u1)) (sd (ecm-sub f s2 s1)))
           (if (ecm-zero-p h)
               (if (ecm-zero-p sd)
                   (ecm-double f q1)
                   (vector (ecm-one f) (ecm-one f) (make-array (ecm-n f) :initial-element 0)))
               (let* ((h2 (ecm-add f h h)) (i (ecm-mul f h2 h2)) (j (ecm-mul f h i))
                      (r (ecm-add f sd sd)) (v (ecm-mul f u1 i))
                      (x3 (ecm-sub f (ecm-sub f (ecm-mul f r r) j) (ecm-add f v v)))
                      (s1j (ecm-mul f s1 j))
                      (y3 (ecm-sub f (ecm-mul f r (ecm-sub f v x3)) (ecm-add f s1j s1j)))
                      (zs (ecm-add f z1 z2))
                      (z3 (ecm-mul f (ecm-sub f (ecm-sub f (ecm-mul f zs zs) z1z1) z2z2) h)))
                 (vector x3 y3 z3))))))))

(defun ecm-to-affine (f q)
  "Back to an affine (cons x y) of plain integers, or :INFINITY."
  (let ((z (svref q 2)))
    (if (ecm-zero-p z)
        :infinity
        (let* ((p (ecm-p f))
               (zi (mod-inverse (ecm-from f z) p))
               (zi2 (mod (* zi zi) p))
               (zi3 (mod (* zi2 zi) p)))
          (cons (mod (* (ecm-from f (svref q 0)) zi2) p)
                (mod (* (ecm-from f (svref q 1)) zi3) p))))))

(defun %ec-double-scalar-mult-shamir (curve k1 pt1 k2 pt2)
  "EC-DOUBLE-SCALAR-MULT (Shamir's trick) on fixnum limbs."
  (let* ((f (%ecm-field-for (ec-p curve)))
         (x1 (ecm-to f (car pt1))) (y1 (ecm-to f (cdr pt1)))
         (x2 (ecm-to f (car pt2))) (y2 (ecm-to f (cdr pt2)))
         (sum (ecm-add-affine f (vector x1 y1 (ecm-one f)) x2 y2))
         (sum-aff (ecm-to-affine f sum))
         (sx (and (consp sum-aff) (ecm-to f (car sum-aff))))
         (sy (and (consp sum-aff) (ecm-to f (cdr sum-aff))))
         (acc (vector (ecm-one f) (ecm-one f) (make-array (ecm-n f) :initial-element 0)))
         (nbits (max (integer-length k1) (integer-length k2))))
    (loop for i from (1- nbits) downto 0 do
      (setf acc (ecm-double f acc))
      (let ((b1 (logbitp i k1)) (b2 (logbitp i k2)))
        (cond
          ((and b1 b2)
           (if sx
               (setf acc (ecm-add-affine f acc sx sy))
               (setf acc (ecm-add-affine f (ecm-add-affine f acc x1 y1) x2 y2))))
          (b1 (setf acc (ecm-add-affine f acc x1 y1)))
          (b2 (setf acc (ecm-add-affine f acc x2 y2))))))
    (ecm-to-affine f acc)))

;;; --- windowed NAF -----------------------------------------------------------------
;;; Verification's k1*G + k2*Q with each scalar in width-W non-adjacent form: digits odd,
;;; |d| < 2^(W-1), at least W-1 zeros between two of them, so about 256/(W+1) additions
;;; per scalar against Shamir's ~192 for both.  The additions take odd multiples of the
;;; point from a table of affine points (and their negatives): the generator's (W = 5)
;;; is made once per curve and kept, Q's (W = 4) per call.  Not constant-time, and need
;;; not be: verification's scalars and points are public.

(defvar *ecm-g-tables* nil "((P . table) ...): the generator's odd multiples, per curve.")
#+modus
(let ((reg (find-symbol "REGISTER-PER-COMPUTATION-SPECIAL" "COMMON-LISP-USER")))
  (when (and reg (fboundp reg)) (funcall reg '*ecm-g-tables*)))

(defun %ec-wnaf (k w)
  "K's width-W NAF digits, least significant first, as a simple-vector.  K is taken apart
into a bit array once (LDB in 24-bit pieces), so the loop shifts no bignum: a positive
digit clears its window's bits, a negative one clears them and carries 1 up past it."
  (let* ((len (+ 2 (integer-length k)))
         (bits (make-array (+ len w) :element-type 'bit :initial-element 0))
         (digits (make-array (1+ (integer-length k)) :initial-element 0))
         (half (ash 1 (1- w))) (full (ash 1 w)))
    (loop for pos from 0 below len by 24
          do (let ((piece (ldb (byte 24 pos) k)))
               (dotimes (b 24)
                 (when (< (+ pos b) len) (setf (sbit bits (+ pos b)) (ldb (byte 1 b) piece))))))
    (dotimes (i (length digits) digits)
      (when (= 1 (sbit bits i))
        (let ((d 0))
          (dotimes (b w) (setf d (logior d (ash (sbit bits (+ i b)) b))))
          (dotimes (b w) (setf (sbit bits (+ i b)) 0))
          (when (>= d half)
            (decf d full)
            ;; k - d = k + |d|: the window (now 0) took d, so add 2^w at i+w
            (loop for c from (+ i w) below (length bits)
                  do (if (= 1 (sbit bits c))
                         (setf (sbit bits c) 0)
                         (progn (setf (sbit bits c) 1) (return)))))
          (setf (svref digits i) d))))))

(defun %ecm-inv (f a)
  "A^-1 in Montgomery form (A in Montgomery form, not zero): one bignum inversion."
  (ecm-to f (mod-inverse (ecm-from f a) (ecm-p f))))

(defun %ecm-odd-multiples (f curve pt w)
  "PT, 3PT, .. (2^(W-1)-1)PT as a vector of (x y -y) in Montgomery limbs, or NIL if one is the
point at infinity (not for a point of prime order).  Two inversions: 2PT is made affine so
the others can be mixed adds from it, and the others stay Jacobian until one batched
inversion (Montgomery's trick) takes all their Z together."
  (declare (ignore curve))
  (let* ((n (ash 1 (- w 2))) (out (make-array n))
         (zero (make-array (ecm-n f) :initial-element 0))
         (x (ecm-to f (car pt))) (y (ecm-to f (cdr pt)))
         (two (ecm-double f (vector x y (ecm-one f)))))
    (when (ecm-zero-p (svref two 2)) (return-from %ecm-odd-multiples nil))
    (setf (svref out 0) (list x y (ecm-sub f zero y)))
    (when (> n 1)
      (let* ((zi (%ecm-inv f (svref two 2))) (zi2 (ecm-mul f zi zi))
             (x2 (ecm-mul f (svref two 0) zi2)) (y2 (ecm-mul f (svref two 1) (ecm-mul f zi2 zi)))
             (jac (make-array n)) (pre (make-array n)) (cur (vector x y (ecm-one f))))
        ;; 3PT, 5PT, ... in Jacobian; PRE[i] the product of their Z up to i
        (loop for i from 1 below n
              do (setf cur (ecm-add-affine f cur x2 y2) (svref jac i) cur)
                 (when (ecm-zero-p (svref cur 2)) (return-from %ecm-odd-multiples nil))
                 (setf (svref pre i) (if (= i 1) (svref cur 2) (ecm-mul f (svref pre (1- i)) (svref cur 2)))))
        (let ((inv (%ecm-inv f (svref pre (1- n)))))
          (loop for i from (1- n) downto 1
                do (let* ((q (svref jac i))
                          (zi (if (= i 1) inv (ecm-mul f inv (svref pre (1- i)))))
                          (zi2 (ecm-mul f zi zi))
                          (ax (ecm-mul f (svref q 0) zi2))
                          (ay (ecm-mul f (svref q 1) (ecm-mul f zi2 zi))))
                     (setf (svref out i) (list ax ay (ecm-sub f zero ay)))
                     (when (> i 1) (setf inv (ecm-mul f inv (svref q 2)))))))))
    out))

(defun %ecm-odd-multiples-jacobian (f pt w)
  "PT, 3PT, .. (2^(W-1)-1)PT as a vector of (P . -P), Jacobian points in Montgomery limbs, or
NIL if one is the point at infinity.  No inversion: for a point used once (verification's Q)
full Jacobian adds later cost less than making the table affine."
  (let* ((n (ash 1 (- w 2))) (out (make-array n))
         (zero (make-array (ecm-n f) :initial-element 0))
         (cur (vector (ecm-to f (car pt)) (ecm-to f (cdr pt)) (ecm-one f)))
         (two (ecm-double f cur)))
    (dotimes (i n out)
      (when (ecm-zero-p (svref cur 2)) (return-from %ecm-odd-multiples-jacobian nil))
      (setf (svref out i)
            (cons cur (vector (svref cur 0) (ecm-sub f zero (svref cur 1)) (svref cur 2))))
      (when (< (1+ i) n) (setf cur (ecm-add-jacobian f cur two))))))

(defun %ec-dsm-jacobian (curve k1 pt1 k2 pt2)
  "K1*PT1 + K2*PT2 as (values field Jacobian-point) when PT1 is the generator, else NIL."
  (let* ((f (%ecm-field-for (ec-p curve)))
         (g-p (and (eql (car pt1) (ec-gx curve)) (eql (cdr pt1) (ec-gy curve))))
         (tg (and g-p (or (cdr (assoc (ec-p curve) *ecm-g-tables*))
                          (let ((tab (%ecm-odd-multiples f curve pt1 5)))
                            (when tab (push (cons (ec-p curve) tab) *ecm-g-tables*))
                            tab))))
         (tq (and tg (%ecm-odd-multiples-jacobian f pt2 4))))
    (when tq
      (let* ((d1 (%ec-wnaf k1 5)) (d2 (%ec-wnaf k2 4))
             (acc (vector (ecm-one f) (ecm-one f) (make-array (ecm-n f) :initial-element 0))))
        (flet ((add (digit table)
                 (let ((e (svref table (ash (abs digit) -1))))
                   (setf acc (if (eq table tq)
                                 (ecm-add-jacobian f acc (if (plusp digit) (car e) (cdr e)))
                                 (ecm-add-affine f acc (first e) (if (plusp digit) (second e) (third e))))))))
          (loop for i from (1- (max (length d1) (length d2))) downto 0
                do (setf acc (ecm-double f acc))
                   (let ((a (if (< i (length d1)) (svref d1 i) 0))
                         (b (if (< i (length d2)) (svref d2 i) 0)))
                     (unless (zerop a) (add a tg))
                     (unless (zerop b) (add b tq)))))
        (values f acc)))))

(defun ec-double-scalar-mult-fast (curve k1 pt1 k2 pt2)
  "K1*PT1 + K2*PT2 on fixnum limbs.  PT1 the generator: the width-5 table of its odd
multiples (affine) is kept per curve; PT2's (width 4, Jacobian) is made here.  Falls back to Shamir's trick
for any other first point, or where a table meets the point at infinity."
  (multiple-value-bind (f acc) (%ec-dsm-jacobian curve k1 pt1 k2 pt2)
    (if f
        (ecm-to-affine f acc)
        (%ec-double-scalar-mult-shamir curve k1 pt1 k2 pt2))))

(defun ec-double-scalar-mult-x-matches (curve k1 pt1 k2 pt2 r)
  "Is K1*PT1 + K2*PT2 a finite point whose x, taken mod the order n, is R (0 < R < n)?
ECDSA verification's last step, without the inversion: X/Z^2 = x for x = R or R + n
\(the x below p that are R mod n), so compare X with x*Z^2 in the field."
  (multiple-value-bind (f acc) (%ec-dsm-jacobian curve k1 pt1 k2 pt2)
    (if (not f)
        (let ((pt (%ec-double-scalar-mult-shamir curve k1 pt1 k2 pt2)))
          (and (not (ec-infinity-p pt)) (= (mod (car pt) (ec-n curve)) r)))
        (let ((z (svref acc 2)))
          (and (not (ecm-zero-p z))
               (let ((zz (ecm-mul f z z)) (xx (ecm-from f (svref acc 0))))
                 (flet ((try (x) (and (< x (ecm-p f)) (= xx (ecm-from f (ecm-mul f (ecm-to f x) zz))))))
                   (or (try r) (try (+ r (ec-n curve)))))))))))

(defun ec-scalar-mult-fast (curve k pt)
  "EC-SCALAR-MULT on fixnum limbs: the same left-to-right double-and-add and mixed adds, one
inversion at the end.  Signing and key generation go through here, not only verification."
  (let* ((f (%ecm-field-for (ec-p curve)))
         (ax (ecm-to f (car pt))) (ay (ecm-to f (cdr pt)))
         (acc (vector (ecm-one f) (ecm-one f) (make-array (ecm-n f) :initial-element 0))))
    (loop for i from (1- (integer-length k)) downto 0 do
      (setf acc (ecm-double f acc))
      (when (logbitp i k)
        (setf acc (ecm-add-affine f acc ax ay))))
    (ecm-to-affine f acc)))
