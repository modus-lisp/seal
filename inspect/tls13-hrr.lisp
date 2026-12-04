;;;; tls13-hrr.lisp — TLS 1.3 HelloRetryRequest: a server that will not take x25519.
;;;;
;;;; Our first ClientHello carries one key share, x25519.  A TLS 1.3 server that wants
;;;; P-256 or P-384 instead answers with a HelloRetryRequest naming the group, and we
;;;; send a second ClientHello with a share on that curve; the transcript then begins
;;;; with a message_hash of the first ClientHello (RFC 8446 §4.1.4).  Real servers do
;;;; this: alice.btc.calendar.opentimestamps.org takes only P-384.
;;;;
;;;; Like tls12.lisp, this runs real handshakes against OpenSSL's s_server on loopback,
;;;; pinned to TLS 1.3 and to one group, so P-256 and P-384 MUST go through a retry and
;;;; X25519 must not.  A completed handshake that reads a page back proves the
;;;; message_hash transcript and the ECDHE secret (the X coordinate, at the field
;;;; length) are what the server computed: either wrong fails as a Finished mismatch.

(in-package #:seal)

(defparameter *tls13-groups*
  '(("P-256"  #x0017 t   "a retry onto P-256")
    ("P-384"  #x0018 t   "a retry onto P-384, what the OpenTimestamps calendar wants")
    ("X25519" #x001d nil "no retry: the regression half"))
  "OpenSSL group name, its id, whether the handshake must take a HelloRetryRequest.")

(defun tls13-serve (cert key group port)
  (uiop:launch-program (list "openssl" "s_server" "-tls1_3" "-groups" group
                             "-cert" (namestring cert) "-key" (namestring key)
                             "-accept" (princ-to-string port) "-www" "-naccept" "4")
                       :output nil :error-output nil))

(defun tls13-try-group (cert key group id retry port)
  "Handshake with a TLS 1.3 server pinned to GROUP and fetch a page.  (values ok-p detail)."
  (let ((server (tls13-serve cert key group port)))
    (unwind-protect
         (progn
           (loop repeat 50
                 until (ignore-errors (let ((s (make-socket-transport "127.0.0.1" port :timeout 1)))
                                        (transport-close s) t))
                 do (sleep 0.1))
           (handler-case
               (let ((conn (connect "127.0.0.1" port :verify nil :alpn nil)))
                 (unwind-protect
                      (progn
                        (tls-send conn (format nil "GET / HTTP/1.0~c~c~c~c"
                                               #\return #\newline #\return #\newline))
                        (let* ((resp (tls-recv conn))
                               (text (and resp (map 'string #'code-char resp))))
                          (values (and (= (tls-version conn) +version-13+)
                                       (= (tls-share-group conn) id)
                                       (eq (and (tls-hrr-group conn) t) retry)
                                       text (search "200 ok" text :test #'char-equal)
                                       t)
                                  (format nil "~a, share 0x~4,'0x, ~:[no retry~;retried~]  ~a"
                                          (tls-connection-cipher-name conn) (tls-share-group conn)
                                          (tls-hrr-group conn)
                                          (if text (subseq text 0 (min 12 (length text))) "no response")))))
                   (ignore-errors (tls-close conn))))
             (error (e) (values nil (format nil "~a: ~a" (type-of e) e)))))
      (ignore-errors (uiop:terminate-process server :urgent t))
      (ignore-errors (uiop:wait-process server)))))

(defun synthetic-hrr (group)
  "The body of a HelloRetryRequest naming GROUP (TLS_AES_128_GCM_SHA256)."
  (let ((exts (concatenate '(vector (unsigned-byte 8))
                           (build-extension +ext-supported-versions+ (bv 3 4))
                           (build-extension +ext-key-share+ (bv (ldb (byte 8 8) group) (ldb (byte 8 0) group))))))
    (concatenate '(vector (unsigned-byte 8))
                 (bv 3 3) +hrr-random+ (bv 0) (bv #x13 #x01) (bv 0)
                 (bv (ldb (byte 8 8) (length exts)) (ldb (byte 8 0) (length exts))) exts)))

(defun run-tls13-hrr (&key (port 14441))
  "Offline checks of HelloRetryRequest parsing, then a real handshake per group.
Returns the number of failures."
  (format t "~%== TLS 1.3 HelloRetryRequest (the server wants another group) ==~%")
  (let ((failures 0))
    (flet ((chk (name good)
             (if good (format t "  PASS ~a~%" name)
                 (progn (incf failures) (format t "  FAIL ~a~%" name)))))
      (chk "a HelloRetryRequest for P-384 is recognised, its group kept"
           (let ((conn (make-tls-connection)))
             (and (eq (parse-server-hello conn (synthetic-hrr #x0018)) :hrr)
                  (eql (tls-hrr-group conn) #x0018))))
      (chk "a HelloRetryRequest for a group we did not offer is refused"
           (typep (nth-value 1 (ignore-errors (parse-server-hello (make-tls-connection)
                                                                  (synthetic-hrr #x0019))))
                  'tls-error))
      (chk "a server point off the curve is refused before any arithmetic"
           (let ((conn (make-tls-connection :share-group #x0017)))
             (multiple-value-bind (d q) (ec-generate-key *p256*)
               (let ((bogus (ec-encode-point *p256* q)))
                 (setf (aref bogus (1- (length bogus))) (logxor 1 (aref bogus (1- (length bogus)))))
                 (setf (tls-client-private-key conn) d (tls-server-public-key conn) bogus)
                 (typep (nth-value 1 (ignore-errors (shared-secret conn))) 'tls-error))))))
    (cond
      ((not (openssl-available-p))
       (format t "  SKIP live groups — no openssl binary to serve against~%"))
      (t
       (let ((dir (merge-pathnames (format nil "seal-tls13-~d/" (random (expt 2 32) (make-random-state t)))
                                   (uiop:temporary-directory))))
         (ensure-directories-exist dir)
         (unwind-protect
              (multiple-value-bind (cert key) (tls12-mint-test-key dir)
                (loop for (group id retry why) in *tls13-groups*
                      for p from port
                      do (multiple-value-bind (ok detail) (tls13-try-group cert key group id retry p)
                           (if ok
                               (format t "  PASS ~7a ~a — ~a~%" group detail why)
                               (progn (incf failures)
                                      (format t "  FAIL ~7a ~a~%" group detail))))))
           (ignore-errors (uiop:delete-directory-tree dir :validate t))))))
    (format t "==== TLS 1.3 HelloRetryRequest: ~d failed ====~%" failures)
    failures))
