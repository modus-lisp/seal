;;;; packages.lisp — seal package definitions

(defpackage #:seal
  (:use #:cl)
  ;; Gray streams, from whichever package this implementation provides them in -- the
  ;; protocol is identical, only the home differs.  See port.lisp.
  (:import-from #+sbcl #:sb-gray #+(and modus (not sbcl)) #:gray-streams
                #:fundamental-binary-input-stream #:fundamental-binary-output-stream
                #:stream-read-byte #:stream-read-sequence #:stream-write-byte
                #:stream-write-sequence #:stream-force-output #:stream-finish-output)
  (:export
   ;; portability (port.lisp)
   #:utf8-encode #:utf8-decode #:wait-readable
   ;; hashes
   #:sha1 #:sha256 #:sha384 #:sha512
   #:sha1-init #:sha1-update #:sha1-final    ; streaming SHA-1
   #:md5                                     ; legacy (TURN long-term credentials)
   ;; hmac
   #:hmac-sha256 #:hmac-sha384 #:hmac-sha1
   ;; hkdf
   #:hkdf-extract #:hkdf-expand #:hkdf
   #:tls13-hkdf-expand-label #:tls13-derive-secret
   ;; block cipher / aead
   #:des-key-schedule #:des-encrypt-block   ; legacy DES (VNC auth)
   #:aes-128-encrypt-block #:aes-256-encrypt-block
   #:aes-128-decrypt-block #:aes-256-decrypt-block
   #:aes-gcm-encrypt #:aes-gcm-decrypt
   #:chacha20-poly1305-encrypt #:chacha20-poly1305-decrypt
   ;; key agreement
   #:x25519 #:x25519-public-key
   ;; hpke (RFC 9180 base mode, DHKEM(X25519)/HKDF-SHA256/AES-256-GCM)
   #:hpke-generate-keypair #:hpke-encap #:hpke-decap
   #:hpke-setup-sender #:hpke-setup-recipient #:hpke-seal #:hpke-open
   #:hpke-base-seal #:hpke-context-p #:hpke-export
   ;; ehbp (Tinfoil's Encrypted HTTP Body Protocol framing)
   #:ehbp-seal-request #:ehbp-request-enc #:ehbp-request-body #:ehbp-request-context
   #:ehbp-response-keys #:ehbp-open-response
   #:ehbp-key-config #:ehbp-key-config-p #:ehbp-key-config-key-id #:ehbp-key-config-kem-id
   #:ehbp-key-config-public-key #:ehbp-key-config-symmetric
   #:ehbp-parse-key-config #:ehbp-select-suite
   ;; signature verification
   #:rsa-public-key #:make-rsa-public-key #:rsa-n #:rsa-e
   #:rsa-pkcs1-verify #:rsa-pss-verify
   #:ecdsa-verify #:ecdsa-sign #:ec-generate-key #:ec-encode-point #:ec-decode-point
   #:ec-field-len #:*p256* #:*p384*
   #:ed25519-verify
   ;; entropy
   #:secure-random-bytes
   ;; x509
   #:parse-certificate #:certificate-subject #:certificate-issuer
   #:certificate-not-before #:certificate-not-after
   #:certificate-subject-alt-names #:certificate-public-key-info
   #:certificate-raw #:certificate-ca-p #:certificate-spki
   #:certificate-sig-scheme #:certificate-sig-hash
   ;; certificate chain verification + trust store
   #:validate-chain #:build-ordered-chain #:verify-cert-signature #:verify-signature
   #:trust-store #:trust-store-p #:make-trust-store-from-pem
   #:load-system-trust-store #:*system-trust-store* #:resolve-trust-store #:pem-certificates #:base64-decode #:base64-encode
   ;; distrust: keys refused even where a trust store holds them
   #:*distrusted-spki-sha256* #:spki-pin #:distrusted-certificate-p
   ;; transport
   #:make-socket-transport #:make-stream-transport #:transport-send #:transport-recv #:transport-close
   ;; tls connection + public API
   #:connect #:tls-send #:tls-recv #:tls-close #:*progress* #:input-pending-p
   #:tls-connection #:tls-connection-p
   #:tls-connection-cipher #:tls-connection-alpn
   #:tls-connection-peer-certificates
   #:with-connection
   ;; dtls 1.2 (webrtc)
   #:make-dtls-session #:dtls-session #:dtls-session-p
   #:dtls-client-handshake #:dtls-send-app #:dtls-handle-datagram
   #:dtls-client-start #:dtls-client-input #:dtls-client-retransmit #:dtls-client-timeout-seconds
   #:dtls-server-start #:dtls-server-input #:dtls-server-retransmit #:dtls-server-timeout-seconds
   #:dtls-server-handshake #:dtls-role #:dtls-srtp-profile
   #:+sig-rsa-pkcs1-sha256+ #:+sig-ecdsa-secp256r1-sha256+
   #:dtls-fingerprint #:dtls-done #:dtls-cipher
   #:dtls-peer-fingerprint #:dtls-peer-cert #:dtls-expected-peer-fingerprint
   #:dtls-export-keying-material          ; RFC 5705 exporter (DTLS-SRTP keys)
   ;; gray stream
   #:tls-stream #:make-tls-stream #:tls-stream-connection #:tls-stream-pending-p
   ;; conditions
   #:tls-error #:tls-alert #:tls-verify-error
   #:tls-certificate-error #:tls-certificate-untrusted-error
   #:tls-certificate-expired-error #:tls-certificate-hostname-error
   #:tls-certificate-bad-signature-error))
