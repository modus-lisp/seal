;;;; tls13.lisp — TLS 1.3 client (RFC 8446).
;;;;
;;;; Full 1-RTT handshake over X25519 key exchange, with AES-128-GCM-SHA256,
;;;; AES-256-GCM-SHA384, and ChaCha20-Poly1305-SHA256. No client certificates,
;;;; no PSK/session resumption. Runs over any TRANSPORT (see transport.lisp).

(in-package #:seal)

;;; ---- constants -------------------------------------------------------------

(defconstant +content-change-cipher-spec+ 20)
(defconstant +content-alert+ 21)
(defconstant +content-handshake+ 22)
(defconstant +content-application-data+ 23)

(defconstant +hs-client-hello+ 1)
(defconstant +hs-server-hello+ 2)
(defconstant +hs-new-session-ticket+ 4)
(defconstant +hs-encrypted-extensions+ 8)
(defconstant +hs-certificate+ 11)
(defconstant +hs-server-key-exchange+ 12)
(defconstant +hs-certificate-request+ 13)
(defconstant +hs-server-hello-done+ 14)
(defconstant +hs-certificate-verify+ 15)
(defconstant +hs-client-key-exchange+ 16)
(defconstant +hs-finished+ 20)
(defconstant +hs-key-update+ 24)   ; post-handshake rekey (RFC 8446 §4.6.3)

(defconstant +ext-server-name+ 0)
(defconstant +ext-supported-groups+ 10)
(defconstant +ext-ec-point-formats+ 11)
(defconstant +ext-signature-algorithms+ 13)
(defconstant +ext-alpn+ 16)
(defconstant +ext-encrypt-then-mac+ 22)
(defconstant +ext-extended-master-secret+ 23)
(defconstant +ext-session-ticket+ 35)
(defconstant +ext-supported-versions+ 43)
(defconstant +ext-psk-key-exchange-modes+ 45)
(defconstant +ext-key-share+ 51)
(defconstant +ext-cookie+ 44)

(defconstant +cs-aes-128-gcm-sha256+ #x1301)
(defconstant +cs-aes-256-gcm-sha384+ #x1302)
(defconstant +cs-chacha20-poly1305-sha256+ #x1303)

;; TLS 1.2 ECDHE suites (RFC 5289 / RFC 7905). AEAD only, no CBC.
(defconstant +cs-ecdhe-rsa-aes128-gcm-sha256+ #xC02F)
(defconstant +cs-ecdhe-ecdsa-aes128-gcm-sha256+ #xC02B)
(defconstant +cs-ecdhe-rsa-chacha20-poly1305-sha256+ #xCCA8)
(defconstant +cs-ecdhe-ecdsa-chacha20-poly1305-sha256+ #xCCA9)

(defconstant +group-x25519+ 29)
(defconstant +group-secp256r1+ 23)
(defconstant +group-secp384r1+ 24)

;; A ServerHello with this random is a HelloRetryRequest: SHA-256("HelloRetryRequest")
;; (RFC 8446 §4.1.3).
(defparameter +hrr-random+
  (coerce #(#xcf #x21 #xad #x74 #xe5 #x9a #x61 #x11 #xbe #x1d #x8c #x02 #x1e #x65 #xb8 #x91
            #xc2 #xa2 #x11 #x16 #x7a #xbb #x8c #x5e #x07 #x9e #x09 #xe2 #xc8 #xa8 #x33 #x9c)
          '(simple-array (unsigned-byte 8) (*))))
(defconstant +version-12+ #x0303)
(defconstant +version-13+ #x0304)

(defconstant +max-fragment+ 16384)

;;; ---- cipher-suite properties ----------------------------------------------

(defun cipher-hash (cipher)
  (if (= cipher +cs-aes-256-gcm-sha384+) :sha384 :sha256))
(defun cipher-key-length (cipher)
  (if (= cipher +cs-aes-128-gcm-sha256+) 16 32))
(defun cipher-aead-encrypt (cipher key nonce plaintext aad)
  (if (= cipher +cs-chacha20-poly1305-sha256+)
      (chacha20-poly1305-encrypt key nonce plaintext aad)
      (aes-gcm-encrypt key nonce plaintext aad)))
(defun cipher-aead-decrypt (cipher key nonce ciphertext aad tag)
  (if (= cipher +cs-chacha20-poly1305-sha256+)
      (chacha20-poly1305-decrypt key nonce ciphertext tag aad)
      (aes-gcm-decrypt key nonce ciphertext aad tag)))

;;; ---- connection state ------------------------------------------------------

(defstruct (tls-connection (:conc-name tls-))
  transport
  (state :init)
  cipher
  host
  client-random server-random
  client-private-key client-public-key server-public-key
  handshake-secret master-secret
  client-hs-secret server-hs-secret
  client-handshake-key client-handshake-iv
  server-handshake-key server-handshake-iv
  client-app-key client-app-iv
  server-app-key server-app-iv
  client-app-secret server-app-secret   ; kept so KeyUpdate can advance them (RFC 8446 §4.6.3)
  (client-seq 0) (server-seq 0)
  (transcript nil)
  (recv-buffer #())
  early-data
  (peer-certificates nil)
  (verify nil)
  (cert-verify-ok :not-checked)
  alpn
  ;; negotiated protocol version (+version-13+ or +version-12+) and, for TLS 1.2,
  ;; the record-layer keys/fixed-IVs derived from the key_block.
  version
  (t12-ems nil)
  t12-client-key t12-server-key t12-client-iv t12-server-iv
  ;; the group of our TLS 1.3 key_share: x25519, or the NIST curve a HelloRetryRequest
  ;; asked for (then CLIENT-PRIVATE-KEY is that curve's scalar).  HRR-GROUP and
  ;; HRR-COOKIE are what the HelloRetryRequest said; SESSION-ID is kept because the
  ;; second ClientHello must repeat the first one's.
  (share-group +group-x25519+)
  hrr-group hrr-cookie session-id)

(defun tls-connection-cipher-name (conn)
  (let ((c (tls-cipher conn)))
    (cond ((null c) nil)
          ((= c +cs-aes-128-gcm-sha256+) "TLS_AES_128_GCM_SHA256")
          ((= c +cs-aes-256-gcm-sha384+) "TLS_AES_256_GCM_SHA384")
          ((= c +cs-chacha20-poly1305-sha256+) "TLS_CHACHA20_POLY1305_SHA256")
          (t (format nil "0x~4,'0x" c)))))

(defun conn-hash (conn) (cipher-hash (tls-cipher conn)))

;;; Public read-only accessors.
(defun tls-connection-cipher (conn) (tls-connection-cipher-name conn))
(defun tls-connection-alpn (conn) (tls-alpn conn))
(defun tls-connection-peer-certificates (conn) (tls-peer-certificates conn))

;;; ---- little-endian / big-endian helpers -----------------------------------

(defun u16be (n) (list (logand (ash n -8) #xff) (logand n #xff)))

(defun bytes-u16 (data pos) (logior (ash (aref data pos) 8) (aref data (1+ pos))))
(defun bytes-u24 (data pos)
  (logior (ash (aref data pos) 16) (ash (aref data (+ pos 1)) 8) (aref data (+ pos 2))))

;;; ---- record & handshake framing -------------------------------------------

(defun make-record (content-type payload)
  (let* ((len (length payload))
         (record (make-array (+ 5 len) :element-type '(unsigned-byte 8))))
    (setf (aref record 0) content-type
          (aref record 1) #x03 (aref record 2) #x03
          (aref record 3) (logand (ash len -8) #xff)
          (aref record 4) (logand len #xff))
    (replace record payload :start1 5)
    record))

(defun make-handshake (msg-type payload)
  (let* ((len (length payload))
         (msg (make-array (+ 4 len) :element-type '(unsigned-byte 8))))
    (setf (aref msg 0) msg-type
          (aref msg 1) (logand (ash len -16) #xff)
          (aref msg 2) (logand (ash len -8) #xff)
          (aref msg 3) (logand len #xff))
    (replace msg payload :start1 4)
    msg))

(defun build-extension (ext-type data)
  (let* ((len (length data))
         (ext (make-array (+ 4 len) :element-type '(unsigned-byte 8))))
    (setf (aref ext 0) (logand (ash ext-type -8) #xff)
          (aref ext 1) (logand ext-type #xff)
          (aref ext 2) (logand (ash len -8) #xff)
          (aref ext 3) (logand len #xff))
    (replace ext data :start1 4)
    ext))

(defun bv (&rest bytes) (make-array (length bytes) :element-type '(unsigned-byte 8)
                                    :initial-contents bytes))

;;; ---- ClientHello extensions ------------------------------------------------

(defun ext-supported-versions ()
  ;; Advertise both TLS 1.3 and TLS 1.2, most-preferred first.
  (build-extension +ext-supported-versions+ (bv 4 #x03 #x04 #x03 #x03)))

(defun ext-supported-groups ()
  ;; x25519 (preferred) plus secp256r1/secp384r1. The NIST curves are advertised
  ;; so that TLS 1.2 servers with an ECDSA-on-P-256/384 certificate accept the
  ;; handshake at all (the elliptic_curves extension also constrains the cert
  ;; curve) — and, having advertised them, we must be able to do the key exchange
  ;; over them, because the choice is the server's: see TLS12-ECDHE-CLIENT-SHARE.
  ;; Under TLS 1.3 the first key_share is x25519; a server that wants P-256 or P-384
  ;; instead answers with a HelloRetryRequest, and the second ClientHello carries a
  ;; share on that curve (alice.btc.calendar.opentimestamps.org takes only P-384).
  (build-extension +ext-supported-groups+ (bv 0 6 0 #x1d 0 #x17 0 #x18)))

(defun ext-signature-algorithms ()
  (build-extension +ext-signature-algorithms+
                   (bv 0 18
                       #x04 #x03 #x05 #x03 #x06 #x03   ; ecdsa sha256/384/512
                       #x08 #x04 #x08 #x05 #x08 #x06   ; rsa_pss_rsae sha256/384/512
                       #x04 #x01 #x05 #x01 #x06 #x01)))  ; rsa_pkcs1 sha256/384/512

(defun ext-key-share (public-key &optional (group +group-x25519+))
  (let* ((n (length public-key))
         (data (make-array (+ 6 n) :element-type '(unsigned-byte 8))))
    (setf (aref data 0) (ldb (byte 8 8) (+ 4 n)) (aref data 1) (ldb (byte 8 0) (+ 4 n))
          (aref data 2) (ldb (byte 8 8) group) (aref data 3) (ldb (byte 8 0) group)
          (aref data 4) (ldb (byte 8 8) n) (aref data 5) (ldb (byte 8 0) n))
    (replace data public-key :start1 6)
    (build-extension +ext-key-share+ data)))

(defun ext-cookie (cookie)
  (let ((data (make-array (+ 2 (length cookie)) :element-type '(unsigned-byte 8))))
    (setf (aref data 0) (ldb (byte 8 8) (length cookie)) (aref data 1) (ldb (byte 8 0) (length cookie)))
    (replace data cookie :start1 2)
    (build-extension +ext-cookie+ data)))

(defun group-curve (group)
  (cond ((= group +group-secp256r1+) *p256*)
        ((= group +group-secp384r1+) *p384*)))

(defun shared-secret (conn)
  "The TLS 1.3 (EC)DHE shared secret with the server's key_share.  On a NIST curve
the server's point is checked on the curve first (an off-curve point would leak our
scalar), and the secret is its X coordinate at the field length (RFC 8446 §7.4.2)."
  (let ((curve (group-curve (tls-share-group conn))))
    (if (null curve)
        (x25519 (tls-client-private-key conn) (tls-server-public-key conn))
        (let ((point (ec-decode-point curve (tls-server-public-key conn))))
          (unless (and point (not (ec-infinity-p point)) (ec-on-curve-p curve point))
            (error 'tls-error :message "ServerHello key_share: point not on the curve"))
          (let ((shared (ec-scalar-mult curve (tls-client-private-key conn) point)))
            (when (ec-infinity-p shared)
              (error 'tls-error :message "ECDHE shared secret is the point at infinity"))
            (i2osp (car shared) (ec-field-len curve)))))))

(defun ext-server-name (hostname)
  (let* ((name-len (length hostname))
         (list-len (+ 3 name-len))
         (data (make-array (+ 2 list-len) :element-type '(unsigned-byte 8))))
    (setf (aref data 0) (logand (ash list-len -8) #xff)
          (aref data 1) (logand list-len #xff)
          (aref data 2) 0
          (aref data 3) (logand (ash name-len -8) #xff)
          (aref data 4) (logand name-len #xff))
    (dotimes (i name-len) (setf (aref data (+ 5 i)) (char-code (char hostname i))))
    (build-extension +ext-server-name+ data)))

(defun ext-alpn (protocols)
  "PROTOCOLS is a list of protocol-name strings."
  (let* ((body (apply #'concatenate '(vector (unsigned-byte 8))
                      (mapcar (lambda (p)
                                (concatenate '(vector (unsigned-byte 8))
                                             (vector (length p))
                                             (map 'vector #'char-code p)))
                              protocols)))
         (data (concatenate '(vector (unsigned-byte 8)) (u16be (length body)) body)))
    (build-extension +ext-alpn+ data)))

(defun ext-psk-key-exchange-modes () (build-extension +ext-psk-key-exchange-modes+ (bv 1 1)))
(defun ext-session-ticket () (build-extension +ext-session-ticket+ #()))
(defun ext-ec-point-formats () (build-extension +ext-ec-point-formats+ (bv 3 0 1 2)))
(defun ext-encrypt-then-mac () (build-extension +ext-encrypt-then-mac+ #()))
(defun ext-extended-master-secret () (build-extension +ext-extended-master-secret+ #()))

;;; ---- ClientHello -----------------------------------------------------------

(defun build-client-hello (conn hostname alpn-protocols &key retry)
  "The ClientHello.  With RETRY, the second one after a HelloRetryRequest: the same
random and session id, a key share on the group the server asked for, its cookie."
  (let* ((client-random (if retry (tls-client-random conn) (secure-random-bytes 32)))
         (curve (and retry (group-curve (tls-hrr-group conn))))
         (private-key nil) (public-key nil))
    (if curve
        (multiple-value-bind (d q) (ec-generate-key curve)
          (setf private-key d public-key (ec-encode-point curve q)))
        (setf private-key (secure-random-bytes 32)
              public-key (x25519-public-key private-key)))
    (setf (tls-client-random conn) client-random
          (tls-client-private-key conn) private-key
          (tls-client-public-key conn) public-key
          (tls-share-group conn) (if retry (tls-hrr-group conn) +group-x25519+))
    (let* ((extensions
             (concatenate 'vector
                          (if hostname (ext-server-name hostname) #())
                          (ext-ec-point-formats)
                          (ext-supported-groups)
                          (ext-session-ticket)
                          (if alpn-protocols (ext-alpn alpn-protocols) #())
                          (ext-encrypt-then-mac)
                          (ext-extended-master-secret)
                          (ext-signature-algorithms)
                          (ext-supported-versions)
                          (ext-psk-key-exchange-modes)
                          (ext-key-share public-key (tls-share-group conn))
                          (if (and retry (tls-hrr-cookie conn)) (ext-cookie (tls-hrr-cookie conn)) #())))
           (ext-len (length extensions))
           (session-id (if retry (tls-session-id conn)
                           (setf (tls-session-id conn) (secure-random-bytes 32))))
           (body (make-array (+ 2 32 1 32 2 14 2 2 ext-len)
                             :element-type '(unsigned-byte 8)))
           (pos 0))
      (flet ((put (b) (setf (aref body pos) b) (incf pos)))
        (put #x03) (put #x03)                     ; legacy_version TLS 1.2
        (dotimes (i 32) (put (aref client-random i)))
        (put 32) (dotimes (i 32) (put (aref session-id i)))
        ;; cipher_suites: TLS 1.3 AEAD suites, then TLS 1.2 ECDHE AEAD suites
        (put 0) (put 14)
        (put #x13) (put #x01) (put #x13) (put #x02) (put #x13) (put #x03)
        (put #xcc) (put #xa8) (put #xcc) (put #xa9)
        (put #xc0) (put #x2b) (put #xc0) (put #x2f)
        ;; compression: null only
        (put 1) (put 0)
        ;; extensions
        (put (logand (ash ext-len -8) #xff)) (put (logand ext-len #xff))
        (dotimes (i ext-len) (put (aref extensions i))))
      (make-handshake +hs-client-hello+ body))))

;;; ---- ServerHello -----------------------------------------------------------

(defun parse-server-hello (conn data)
  "Read a ServerHello into CONN.  Returns :HRR if it is a HelloRetryRequest (its group
in HRR-GROUP, its cookie in HRR-COOKIE), else T."
  (when (< (length data) 38)
    (error 'tls-error :message "ServerHello too short"))
  (let ((pos 2)                                   ; skip legacy_version
        (hrr (equalp (subseq data 2 34) +hrr-random+)))
    (setf (tls-server-random conn) (subseq data pos (+ pos 32)))
    (incf pos 32)
    (incf pos (1+ (aref data pos)))               ; skip session id echo
    (let ((cipher (bytes-u16 data pos)))
      (unless (member cipher (list +cs-aes-128-gcm-sha256+ +cs-aes-256-gcm-sha384+
                                   +cs-chacha20-poly1305-sha256+
                                   +cs-ecdhe-rsa-aes128-gcm-sha256+
                                   +cs-ecdhe-ecdsa-aes128-gcm-sha256+
                                   +cs-ecdhe-rsa-chacha20-poly1305-sha256+
                                   +cs-ecdhe-ecdsa-chacha20-poly1305-sha256+))
        (error 'tls-error :message (format nil "unsupported cipher suite 0x~4,'0x" cipher)))
      (setf (tls-cipher conn) cipher)
      (incf pos 2))
    (incf pos)                                     ; compression method (0)
    ;; Absent a supported_versions extension the server has chosen TLS 1.2.
    (setf (tls-version conn) +version-12+)
    (when (>= (length data) (+ pos 2))
      (let* ((ext-len (bytes-u16 data pos))
             (ext-end (+ pos 2 ext-len)))
        (incf pos 2)
        (loop while (< pos ext-end) do
          (let ((ext-type (bytes-u16 data pos))
                (ext-data-len (bytes-u16 data (+ pos 2))))
            (incf pos 4)
            (cond
              ((and (= ext-type +ext-key-share+) hrr)
               ;; a HelloRetryRequest's key_share is just the group it wants
               (setf (tls-hrr-group conn) (bytes-u16 data pos)))
              ((= ext-type +ext-cookie+)
               (setf (tls-hrr-cookie conn) (subseq data (+ pos 2) (+ pos 2 (bytes-u16 data pos)))))
              ((= ext-type +ext-key-share+)
               (let ((group (bytes-u16 data pos))
                     (key-len (bytes-u16 data (+ pos 2))))
                 (when (and (= group (tls-share-group conn))
                            (<= (+ pos 4 key-len) (+ pos ext-data-len)))
                   (setf (tls-server-public-key conn) (subseq data (+ pos 4) (+ pos 4 key-len))))))
              ((= ext-type +ext-supported-versions+)
               (setf (tls-version conn) (bytes-u16 data pos)))
              ((= ext-type +ext-extended-master-secret+)
               (setf (tls-t12-ems conn) t)))
            (incf pos ext-data-len)))))
    (cond (hrr
           (unless (= (tls-version conn) +version-13+)
             (error 'tls-error :message "HelloRetryRequest outside TLS 1.3"))
           (unless (and (tls-hrr-group conn) (group-curve (tls-hrr-group conn)))
             (error 'tls-error :message
                    (format nil "HelloRetryRequest for group ~a, which we did not offer"
                            (tls-hrr-group conn))))
           :hrr)
          (t
           (when (= (tls-version conn) +version-13+)
             (unless (tls-server-public-key conn)
               (error 'tls-error :message "ServerHello without a key_share for our group")))
           t))))

;;; ---- key schedule ----------------------------------------------------------

(defun transcript-hash (conn)
  (digest-hash (conn-hash conn)
               (apply #'concatenate 'vector (reverse (tls-transcript conn)))))

(defun add-to-transcript (conn msg) (push msg (tls-transcript conn)))

(defun derive-traffic-keys (conn secret)
  "Return (values key iv) for a traffic SECRET."
  (let ((which (conn-hash conn)))
    (values (tls13-hkdf-expand-label secret "key" #() (cipher-key-length (tls-cipher conn)) which)
            (tls13-hkdf-expand-label secret "iv" #() 12 which))))

(defun derive-handshake-keys (conn)
  "Derive handshake traffic secrets/keys after ServerHello (RFC 8446 §7.1)."
  (let* ((which (conn-hash conn))
         (hash-len (hash-length which))
         (shared (shared-secret conn))
         (zero (make-array hash-len :element-type '(unsigned-byte 8) :initial-element 0))
         (empty-hash (digest-hash which #()))
         (early-secret (hkdf-extract zero zero which))
         (derived (tls13-derive-secret early-secret "derived" empty-hash which))
         (handshake-secret (hkdf-extract derived shared which))
         (th (transcript-hash conn))
         (c-hs (tls13-derive-secret handshake-secret "c hs traffic" th which))
         (s-hs (tls13-derive-secret handshake-secret "s hs traffic" th which))
         (derived2 (tls13-derive-secret handshake-secret "derived" empty-hash which))
         (master (hkdf-extract derived2 zero which)))
    (setf (tls-handshake-secret conn) handshake-secret
          (tls-master-secret conn) master
          (tls-client-hs-secret conn) c-hs
          (tls-server-hs-secret conn) s-hs)
    (multiple-value-bind (k iv) (derive-traffic-keys conn c-hs)
      (setf (tls-client-handshake-key conn) k (tls-client-handshake-iv conn) iv))
    (multiple-value-bind (k iv) (derive-traffic-keys conn s-hs)
      (setf (tls-server-handshake-key conn) k (tls-server-handshake-iv conn) iv))))

(defun derive-application-keys (conn transcript-hash)
  (let* ((which (conn-hash conn))
         (master (tls-master-secret conn))
         (c-ap (tls13-derive-secret master "c ap traffic" transcript-hash which))
         (s-ap (tls13-derive-secret master "s ap traffic" transcript-hash which)))
    (setf (tls-client-app-secret conn) c-ap (tls-server-app-secret conn) s-ap)
    (multiple-value-bind (k iv) (derive-traffic-keys conn c-ap)
      (setf (tls-client-app-key conn) k (tls-client-app-iv conn) iv))
    (multiple-value-bind (k iv) (derive-traffic-keys conn s-ap)
      (setf (tls-server-app-key conn) k (tls-server-app-iv conn) iv))
    (setf (tls-client-seq conn) 0 (tls-server-seq conn) 0)))

;;; ---- post-handshake key update (RFC 8446 §4.6.3) ---------------------------

(defun %advance-secret (conn secret)
  "The next-generation application_traffic_secret: HKDF-Expand-Label(secret,
   \"traffic upd\", \"\", Hash.length)."
  (let ((which (conn-hash conn)))
    (tls13-hkdf-expand-label secret "traffic upd" #() (hash-length which) which)))

(defun %key-update-recv (conn)
  "Peer sent a KeyUpdate: advance OUR receiving (server) app secret + key/iv and reset
   the receive sequence — the KeyUpdate itself was the last record under the old key."
  (let ((next (%advance-secret conn (tls-server-app-secret conn))))
    (setf (tls-server-app-secret conn) next)
    (multiple-value-bind (k iv) (derive-traffic-keys conn next)
      (setf (tls-server-app-key conn) k (tls-server-app-iv conn) iv))
    (setf (tls-server-seq conn) 0)))

(defun %key-update-send (conn)
  "Send our own KeyUpdate (update_not_requested), then advance our sending (client) app
   secret + key/iv and reset the send sequence — the KeyUpdate goes out under the OLD
   key, subsequent records under the new one."
  (transport-send (tls-transport conn)
                  (encrypt-record conn (make-handshake +hs-key-update+ (bv 0))
                                  +content-handshake+ :app t))
  (let ((next (%advance-secret conn (tls-client-app-secret conn))))
    (setf (tls-client-app-secret conn) next)
    (multiple-value-bind (k iv) (derive-traffic-keys conn next)
      (setf (tls-client-app-key conn) k (tls-client-app-iv conn) iv))
    (setf (tls-client-seq conn) 0)))

(defun handle-post-handshake (conn plaintext)
  "Process post-handshake handshake messages (RFC 8446 §4.6) in a decrypted handshake
   record: a KeyUpdate rekeys our receive keys (and, if update_requested, we answer with
   our own KeyUpdate); NewSessionTicket and the rest are ignored.  Returns NIL."
  (let ((i 0) (n (length plaintext)))
    (loop while (<= (+ i 4) n) do
      (let* ((mtype (aref plaintext i))
             (len (logior (ash (aref plaintext (+ i 1)) 16)
                          (ash (aref plaintext (+ i 2)) 8)
                          (aref plaintext (+ i 3))))
             (body (+ i 4)))
        (when (> (+ body len) n) (return))
        (when (= mtype +hs-key-update+)
          (%key-update-recv conn)
          (when (and (>= len 1) (= (aref plaintext body) 1))   ; update_requested
            (%key-update-send conn)))
        (setf i (+ body len)))))
  nil)

(defun finished-verify-data (conn secret)
  (let* ((which (conn-hash conn))
         (finished-key (tls13-hkdf-expand-label secret "finished" #() (hash-length which) which)))
    (if (eq which :sha384)
        (hmac-sha384 finished-key (transcript-hash conn))
        (hmac-sha256 finished-key (transcript-hash conn)))))

;;; ---- record protection -----------------------------------------------------

(defun build-nonce (iv seq)
  (let ((nonce (copy-seq iv)))
    (dotimes (i 8)
      (setf (aref nonce (- 11 i))
            (logxor (aref nonce (- 11 i)) (logand (ash seq (* -8 i)) #xff))))
    nonce))

(defun encrypt-record (conn plaintext content-type &key app)
  (let* ((cipher (tls-cipher conn))
         (key (if app (tls-client-app-key conn) (tls-client-handshake-key conn)))
         (iv (if app (tls-client-app-iv conn) (tls-client-handshake-iv conn)))
         (seq (tls-client-seq conn))
         (nonce (build-nonce iv seq))
         (inner (concatenate '(vector (unsigned-byte 8)) plaintext (vector content-type)))
         (ct-len (+ (length inner) 16))
         (aad (make-array 5 :element-type '(unsigned-byte 8))))
    (setf (aref aad 0) +content-application-data+ (aref aad 1) #x03 (aref aad 2) #x03
          (aref aad 3) (logand (ash ct-len -8) #xff) (aref aad 4) (logand ct-len #xff))
    (let* ((result (cipher-aead-encrypt cipher key nonce inner aad))
           (ciphertext (car result))
           (tag (cdr result))
           (record (make-array (+ 5 (length ciphertext) 16) :element-type '(unsigned-byte 8))))
      (setf (tls-client-seq conn) (1+ seq))
      (replace record aad)
      (replace record ciphertext :start1 5)
      (replace record tag :start1 (+ 5 (length ciphertext)))
      record)))

(defun decrypt-record (conn record &key app)
  (when (< (length record) 21) (return-from decrypt-record nil))
  (let* ((cipher (tls-cipher conn))
         (key (if app (tls-server-app-key conn) (tls-server-handshake-key conn)))
         (iv (if app (tls-server-app-iv conn) (tls-server-handshake-iv conn)))
         (seq (tls-server-seq conn))
         (nonce (build-nonce iv seq))
         (aad (subseq record 0 5))
         (body (subseq record 5))
         (ct-len (- (length body) 16))
         (ct (subseq body 0 ct-len))
         (tag (subseq body ct-len))
         (inner (cipher-aead-decrypt cipher key nonce ct aad tag)))
    (unless inner (return-from decrypt-record nil))
    (setf (tls-server-seq conn) (1+ seq))
    (let ((end (1- (length inner))))
      (loop while (and (> end 0) (zerop (aref inner end))) do (decf end))
      (list (aref inner end) (subseq inner 0 end)))))

;;; ---- record buffering ------------------------------------------------------

(defun buffer-append (a b)
  (cond ((or (null a) (zerop (length a))) b)
        ((or (null b) (zerop (length b))) a)
        (t (concatenate 'vector a b))))

(defun input-pending-p (conn)
  "True when TLS-RECV has something to work on without waiting: a complete record
is already buffered, or the socket is readable right now.  A transport with no
descriptor answers T (it cannot be asked).  For a caller that drives several
connections from ONE thread by readiness, as cl-nostr's relay pump does on modus,
where a connection's state may only be touched by the thread that owns it.  It is
not a promise that the read will not block at all: a record still arriving, or a
post-handshake message with no application data behind it, waits -- up to the
transport's TIMEOUT."
  (let ((buf (tls-recv-buffer conn)))
    (or (and buf (>= (length buf) 5) (>= (length buf) (+ 5 (bytes-u16 buf 3))))
        (let ((fd (transport-fd (tls-transport conn))))
          (if fd (and (wait-readable fd 0) t) t)))))

(defun extract-record (buffer)
  "Return (values record remaining) or NIL if BUFFER holds no full record."
  (when (or (null buffer) (< (length buffer) 5)) (return-from extract-record nil))
  (let ((total (+ 5 (bytes-u16 buffer 3))))
    (when (< (length buffer) total) (return-from extract-record nil))
    (values (subseq buffer 0 total)
            (if (> (length buffer) total) (subseq buffer total) #()))))

;;; ---- Certificate message parsing ------------------------------------------

(defun parse-certificate-message (conn hs-msg)
  "Extract and parse the peer certificate chain from a Certificate handshake."
  (let* ((body-start 4)                            ; skip handshake header
         (ctx-len (aref hs-msg body-start))
         (pos (+ body-start 1 ctx-len))
         (list-len (bytes-u24 hs-msg pos))
         (list-end (+ pos 3 list-len))
         (certs nil))
    (incf pos 3)
    (loop while (< pos list-end) do
      (let* ((cert-len (bytes-u24 hs-msg pos))
             (cert-der (subseq hs-msg (+ pos 3) (+ pos 3 cert-len)))
             (ext-len (bytes-u16 hs-msg (+ pos 3 cert-len))))
        (push (handler-case (parse-certificate cert-der)
                (error () (make-certificate :raw cert-der)))
              certs)
        (incf pos (+ 3 cert-len 2 ext-len))))
    (setf (tls-peer-certificates conn) (nreverse certs))))

;;; ---- CertificateVerify (RFC 8446 §4.4.3) ----------------------------------

(defun tls-signature-scheme (code)
  "Map a TLS 1.3 SignatureScheme code to (values scheme hash salt).
Returns NIL for schemes seal cannot verify (so they fail closed)."
  (case code
    (#x0401 (values :rsa-pkcs1 :sha256 nil))
    (#x0501 (values :rsa-pkcs1 :sha384 nil))
    (#x0601 (values :rsa-pkcs1 :sha512 nil))
    (#x0403 (values :ecdsa :sha256 nil))         ; ecdsa_secp256r1_sha256
    (#x0503 (values :ecdsa :sha384 nil))         ; ecdsa_secp384r1_sha384
    (#x0804 (values :rsa-pss :sha256 nil))       ; rsa_pss_rsae_sha256
    (#x0805 (values :rsa-pss :sha384 nil))
    (#x0806 (values :rsa-pss :sha512 nil))
    (#x0809 (values :rsa-pss :sha256 nil))       ; rsa_pss_pss_sha256
    (#x080a (values :rsa-pss :sha384 nil))
    (#x080b (values :rsa-pss :sha512 nil))
    (#x0807 (values :ed25519 nil nil))
    (t (values nil nil nil))))

(defparameter +certificate-verify-context+
  (concatenate '(vector (unsigned-byte 8))
               (make-array 64 :element-type '(unsigned-byte 8) :initial-element #x20)
               (map 'vector #'char-code "TLS 1.3, server CertificateVerify")
               #(0)))

(defun verify-certificate-verify (conn hs-msg)
  "Verify the server's CertificateVerify signature over the handshake transcript
with the leaf certificate's public key. Raises on failure."
  (let* ((code (bytes-u16 hs-msg 4))
         (sig-len (bytes-u16 hs-msg 6))
         (signature (subseq hs-msg 8 (+ 8 sig-len)))
         ;; transcript hash covers ClientHello .. Certificate (this message is
         ;; not yet in the transcript).
         (th (transcript-hash conn))
         (signed (concatenate '(vector (unsigned-byte 8))
                              +certificate-verify-context+ th))
         (leaf (first (tls-peer-certificates conn))))
    (multiple-value-bind (scheme hash salt) (tls-signature-scheme code)
      (unless (and scheme leaf (certificate-spki leaf))
        (error 'tls-certificate-bad-signature-error
               :message (format nil "unsupported CertificateVerify scheme 0x~4,'0x" code)))
      (unless (verify-signature (certificate-spki leaf) scheme hash salt signed signature)
        (error 'tls-certificate-bad-signature-error
               :message "CertificateVerify signature did not verify"))
      (setf (tls-cert-verify-ok conn) t))))

;;; ---- the handshake ---------------------------------------------------------

(defun process-encrypted-handshake (conn plaintext)
  "Walk the decrypted handshake messages; return T once Finished is seen."
  (let ((pos 0) (finished nil))
    (loop while (< pos (length plaintext)) do
      (when (< (- (length plaintext) pos) 4) (return))
      (let* ((hs-type (aref plaintext pos))
             (hs-len (bytes-u24 plaintext (+ pos 1)))
             (hs-end (+ pos 4 hs-len)))
        (when (> hs-end (length plaintext)) (return))
        (let ((hs-msg (subseq plaintext pos hs-end)))
          (cond
            ((= hs-type +hs-encrypted-extensions+)
             (parse-encrypted-extensions conn hs-msg)
             (add-to-transcript conn hs-msg))
            ((= hs-type +hs-certificate+)
             (parse-certificate-message conn hs-msg)
             (add-to-transcript conn hs-msg))
            ((= hs-type +hs-certificate-verify+)
             ;; Proof of possession: verify before folding it into the
             ;; transcript (the signature covers CH..Certificate). Only when the
             ;; caller asked for authentication.
             (when (tls-verify conn)
               (verify-certificate-verify conn hs-msg))
             (add-to-transcript conn hs-msg))
            ((= hs-type +hs-finished+)
             ;; verify server Finished before adding it to the transcript
             (let ((expected (finished-verify-data conn (tls-server-hs-secret conn)))
                   (got (subseq hs-msg 4)))
               (unless (equalp expected got)
                 (error 'tls-error :message "server Finished verify_data mismatch")))
             (add-to-transcript conn hs-msg)
             (setf finished t))
            ((= hs-type +hs-new-session-ticket+) nil)  ; ignored
            (t nil))
          (setf pos hs-end))))
    finished))

(defun parse-encrypted-extensions (conn hs-msg)
  "Pull the negotiated ALPN protocol out of EncryptedExtensions, if any."
  (when (> (length hs-msg) 6)
    (let ((ext-len (bytes-u16 hs-msg 4)) (pos 6))
      (loop while (< pos (min (+ 6 ext-len) (length hs-msg))) do
        (let ((ext-type (bytes-u16 hs-msg pos))
              (ext-data-len (bytes-u16 hs-msg (+ pos 2))))
          (when (= ext-type +ext-alpn+)
            (let ((proto-len (aref hs-msg (+ pos 6))))
              (setf (tls-alpn conn)
                    (map 'string #'code-char (subseq hs-msg (+ pos 7) (+ pos 7 proto-len))))))
          (incf pos (+ 4 ext-data-len)))))))

(defun read-server-hello (conn transport recv-buffer)
  "Read the next ServerHello into CONN (skipping a change_cipher_spec record) and add
it to the transcript.  Returns (values T-or-:HRR remaining-recv-buffer)."
  (loop
    ;; A TCP read may return only part of the ServerHello record; keep reading until
    ;; the whole record is buffered rather than treating a short read as an error.
    (multiple-value-bind (record remaining)
        (loop
          (multiple-value-bind (rec rest) (extract-record recv-buffer)
            (when rec (return (values rec rest)))
            (let ((more (transport-recv transport)))
              (unless more (error 'tls-error :message "incomplete ServerHello record"))
              (setf recv-buffer (concatenate '(vector (unsigned-byte 8))
                                             recv-buffer more)))))
      (setf recv-buffer remaining)
      (let ((ctype (aref record 0)))
        (when (= ctype +content-alert+)
          (error 'tls-alert :level (aref record 5) :description (aref record 6)))
        (unless (= ctype +content-change-cipher-spec+)
          (unless (= ctype +content-handshake+)
            (error 'tls-error :message (format nil "expected handshake, got record type ~d" ctype)))
          (let ((hs (subseq record 5)))
            (unless (= (aref hs 0) +hs-server-hello+)
              (error 'tls-error :message (format nil "expected ServerHello, got ~d" (aref hs 0))))
            (let* ((msg-len (bytes-u24 hs 1))
                   (kind (parse-server-hello conn (subseq hs 4 (+ 4 msg-len)))))
              (add-to-transcript conn (subseq hs 0 (+ 4 msg-len)))
              ;; The rest of THIS record: a TLS 1.2 server may coalesce its whole
              ;; flight (ServerHello, Certificate, ServerKeyExchange,
              ;; ServerHelloDone) into one record -- AMD's KDS does.  Those
              ;; messages were dropped here, and the TLS 1.2 path then waited for
              ;; them until the read timed out.  Hand them on as a record of
              ;; their own, ahead of anything read beyond this one.
              (when (> (length hs) (+ 4 msg-len))
                (setf recv-buffer
                      (buffer-append (make-record +content-handshake+ (subseq hs (+ 4 msg-len)))
                                     recv-buffer)))
              (return (values kind recv-buffer)))))))))

(defun handshake (conn hostname alpn-protocols)
  "Run the TLS 1.3 client handshake. Returns CONN or signals a TLS-ERROR."
  (let ((transport (tls-transport conn))
        (recv-buffer #()))
    ;; 1. ClientHello
    (let ((ch (build-client-hello conn hostname alpn-protocols)))
      (add-to-transcript conn ch)
      (unless (transport-send transport (make-record +content-handshake+ ch))
        (error 'tls-error :message "failed to send ClientHello")))
    ;; 2. ServerHello -- or a HelloRetryRequest, answered once with a second ClientHello
    ;;    (RFC 8446 §4.1.4): the transcript then starts with a message_hash of the first.
    (loop for attempt from 0
          for kind = (multiple-value-bind (k rest) (read-server-hello conn transport recv-buffer)
                       (setf recv-buffer rest) k)
          while (eq kind :hrr)
          do (when (plusp attempt)
               (error 'tls-error :message "a second HelloRetryRequest"))
             (let* ((transcript (reverse (tls-transcript conn)))   ; (CH1 HRR)
                    (which (conn-hash conn))
                    (ch1-hash (digest-hash which (first transcript)))
                    (message-hash (concatenate '(vector (unsigned-byte 8))
                                               (vector 254 0 0 (length ch1-hash)) ch1-hash)))
               (setf (tls-transcript conn) (list (second transcript) message-hash))
               (let ((ch2 (build-client-hello conn hostname alpn-protocols :retry t)))
                 (add-to-transcript conn ch2)
                 ;; no change_cipher_spec here: the one before our Finished is the one
                 ;; middlebox compatibility allows (RFC 8446 §D.4)
                 (unless (transport-send transport (make-record +content-handshake+ ch2))
                   (error 'tls-error :message "failed to send the second ClientHello")))))
    ;; 3. continue on the negotiated version's path. TLS 1.3 keeps the RFC 8446
    ;;    key schedule and encrypted flight; TLS 1.2 runs its own ECDHE exchange
    ;;    (see tls12.lisp).
    (if (= (tls-version conn) +version-13+)
        (tls13-continue-handshake conn transport recv-buffer)
        (tls12-server-flight conn transport recv-buffer))))

(defun tls13-continue-handshake (conn transport recv-buffer)
  "Finish a TLS 1.3 handshake after ServerHello: derive handshake keys, process
the encrypted server flight, and send the client Finished."
  ;; handshake keys
  (derive-handshake-keys conn)
  ;; encrypted handshake flight
  (let ((finished nil))
    (loop
      ;; Once the server Finished is processed the handshake is complete; any
      ;; further records already buffered are app-keyed (a pipelined
      ;; NewSessionTicket) and must not be decrypted with the handshake key.
      (when finished (return))
      (multiple-value-bind (record remaining) (extract-record recv-buffer)
        (unless record
          (when finished (return))
          (let ((more (transport-recv transport)))
            (unless more (error 'tls-error :message "timed out awaiting handshake flight"))
            (setf recv-buffer (buffer-append recv-buffer more))
            (multiple-value-setq (record remaining) (extract-record recv-buffer))))
        (when record
          (setf recv-buffer remaining)
          (let ((rtype (aref record 0)))
            (cond
              ((= rtype +content-change-cipher-spec+) nil)
              ((= rtype +content-application-data+)
               (let ((dec (decrypt-record conn record)))
                 (unless dec (error 'tls-error :message "handshake record decryption failed"))
                 (unless (= (first dec) +content-handshake+)
                   (error 'tls-error :message
                          (format nil "unexpected inner content type ~d" (first dec))))
                 (when (process-encrypted-handshake conn (second dec))
                   (setf finished t))))
              (t (error 'tls-error :message
                        (format nil "unexpected record type ~d in handshake" rtype))))))))
    (unless finished (error 'tls-error :message "server Finished not received"))
    ;; Preserve any records the server pipelined after Finished (a NewSessionTicket,
    ;; already app-keyed) so tls-recv processes them with the app key and the server
    ;; sequence stays in sync with the response that follows.
    (setf (tls-recv-buffer conn) recv-buffer))
  ;; client Finished (+ CCS for middlebox compatibility) then app keys
  (let* ((th (transcript-hash conn))
         (verify (finished-verify-data conn (tls-client-hs-secret conn)))
         (finished-msg (make-handshake +hs-finished+ verify))
         (encrypted (encrypt-record conn finished-msg +content-handshake+))
         (ccs (bv 20 3 3 0 1 1)))
    (derive-application-keys conn th)
    (let ((early (tls-early-data conn)))
      (if early
          (let ((app (encrypt-record conn early +content-application-data+ :app t)))
            (transport-send transport (concatenate 'vector ccs encrypted app)))
          (transport-send transport (concatenate 'vector ccs encrypted)))))
  (setf (tls-state conn) :established)
  conn)

;;; ---- application data ------------------------------------------------------

(defun tls-send (conn data)
  "Send application DATA (a byte vector or string) over an established CONN."
  (let ((data (if (stringp data) (map '(vector (unsigned-byte 8)) #'char-code data) data))
        (transport (tls-transport conn)))
    (let ((len (length data)) (offset 0))
      (loop while (< offset len) do
        (let* ((chunk-size (min +max-fragment+ (- len offset)))
               (chunk (subseq data offset (+ offset chunk-size)))
               (record (if (= (tls-version conn) +version-12+)
                           (tls12-encrypt-record conn +content-application-data+ chunk)
                           (encrypt-record conn chunk +content-application-data+ :app t))))
          (unless (transport-send transport record)
            (return-from tls-send nil))
          (incf offset chunk-size)))
      t)))

(defun tls-recv (conn)
  "Receive the next chunk of application data. Returns a byte vector, or NIL at
end of stream."
  (when (and (tls-version conn) (= (tls-version conn) +version-12+))
    (return-from tls-recv (tls12-recv conn)))
  (let ((transport (tls-transport conn))
        (recv-buffer (or (tls-recv-buffer conn) #())))
    (loop
      (multiple-value-bind (record remaining) (extract-record recv-buffer)
        (unless record
          (let ((more (transport-recv transport)))
            (unless more
              (setf (tls-recv-buffer conn) recv-buffer)
              (return-from tls-recv nil))
            (setf recv-buffer (buffer-append recv-buffer more))
            (multiple-value-setq (record remaining) (extract-record recv-buffer))))
        (when record
          (setf recv-buffer remaining)
          (let ((rtype (aref record 0)))
            (cond
              ((= rtype +content-application-data+)
               (let ((dec (decrypt-record conn record :app t)))
                 (unless dec
                   (setf (tls-recv-buffer conn) recv-buffer)
                   (return-from tls-recv nil))
                 (let ((ctype (first dec)) (plaintext (second dec)))
                   (cond
                     ((= ctype +content-application-data+)
                      (setf (tls-recv-buffer conn) recv-buffer)
                      (return-from tls-recv plaintext))
                     ((= ctype +content-handshake+)       ; KeyUpdate / NewSessionTicket / etc.
                      (handle-post-handshake conn plaintext))
                     ((= ctype +content-alert+)
                      (setf (tls-recv-buffer conn) recv-buffer)
                      (return-from tls-recv nil))))))
              (t (setf (tls-recv-buffer conn) recv-buffer)
                 (return-from tls-recv nil)))))))))

(defun tls-close (conn)
  "Send a close_notify alert and close the underlying transport."
  (ignore-errors
    (when (eq (tls-state conn) :established)
      (transport-send (tls-transport conn)
                      (if (= (tls-version conn) +version-12+)
                          (tls12-encrypt-record conn +content-alert+ (bv 1 0))
                          (encrypt-record conn (bv 1 0) +content-alert+ :app t)))))
  (transport-close (tls-transport conn))
  (setf (tls-state conn) :closed)
  nil)

;;; ---- verification ----------------------------------------------------------

(defun run-verification (conn verify host trust-store)
  "Apply the VERIFY policy against CONN's peer certificates.
VERIFY may be:
  T          full validation: chain to a trusted CA + validity dates + hostname
             + the CertificateVerify signature (the secure default);
  :hostname  leaf-cert name match only, plus CertificateVerify (no chain);
  NIL        no authentication whatsoever (see the README);
  a function of (certificates host) returning a generalized boolean."
  (let ((certs (tls-peer-certificates conn)))
    (cond
      ((null verify) t)
      ((eq verify t)
       (unless certs
         (error 'tls-certificate-error :message "server presented no certificates"))
       ;; CertificateVerify was checked during the handshake; make sure of it.
       (unless (eq (tls-cert-verify-ok conn) t)
         (error 'tls-certificate-bad-signature-error
                :message "CertificateVerify was not established"))
       (handler-case (validate-chain certs (resolve-trust-store trust-store) host)
         (tls-certificate-untrusted-error (e)
           ;; Windows may trust the root without having it yet: ask it, then look again
           (unless (and (member trust-store '(nil :system))
                        (windows-fetch-root (car (last (build-ordered-chain certs)))))
             (error e))
           (forget-windows-trust-store)
           (validate-chain certs (resolve-trust-store trust-store) host)))
       t)
      ((eq verify :hostname)
       (unless (and certs (certificate-matches-host-p (first certs) host))
         (error 'tls-certificate-hostname-error
                :message (format nil "no certificate name matches ~a" host)))
       t)
      ((functionp verify)
       (unless (funcall verify certs host)
         (error 'tls-verify-error :message "verify function rejected the certificate"))
       t)
      (t (error 'tls-error :message "invalid :verify option")))))

;;; ---- public entry point ----------------------------------------------------

(defun connect (host port &key (verify t) (timeout 30) transport
                              (trust-store :system)
                              (alpn '("http/1.1")) early-data)
  "Open a TLS connection to HOST:PORT and complete the handshake. TLS 1.3 is
preferred; servers that only speak TLS 1.2 fall back to the ECDHE path (see
tls12.lisp).

  :verify      authentication policy, T by default (the secure default for real
               use): build and verify the certificate chain to a trusted CA,
               check validity dates and hostname, and verify the server's
               CertificateVerify signature. Other values: :hostname (name match
               only), NIL (no authentication — see the README), or a function
               (certificates host) -> generalized-boolean.
  :trust-store with :verify T, the CA trust anchors: a TRUST-STORE, :system
               (default; the OS CA bundle), or a pathname/string to a PEM file.
  :timeout     per-receive socket timeout, seconds.
  :transport   a pre-built TRANSPORT; if NIL, a TCP transport is opened to HOST:PORT.
  :alpn        list of ALPN protocol names to advertise (NIL to omit).
  :early-data  optional application bytes sent alongside the client Finished.

Returns a TLS-CONNECTION, or signals a TLS-ERROR / TLS-CERTIFICATE-ERROR."
  (let* ((tp (or transport (make-socket-transport host port :timeout timeout)))
         (conn (make-tls-connection :transport tp
                                    :host (and (stringp host) host)
                                    :verify verify
                                    :early-data early-data)))
    (handler-case
        (progn
          (note-progress :securing host)
          (handshake conn (and (stringp host) host) alpn)
          (note-progress :verifying host)
          (run-verification conn verify host trust-store)
          conn)
      (error (e)
        (ignore-errors (transport-close tp))
        (error e)))))

(defmacro with-connection ((var host port &rest options) &body body)
  "Open a TLS connection bound to VAR, run BODY, and close it afterward."
  `(let ((,var (connect ,host ,port ,@options)))
     (unwind-protect (progn ,@body)
       (tls-close ,var))))
