;;;; self-test.lisp — the seal self-test: every offline check.
;;;;
;;;; Run via ASDF, which is what bin/test does:
;;;;   (asdf:test-system :seal)
;;;; The live interop check (real HTTPS hosts) needs the network, so it is not part of
;;;; this; pass :LIVE T, or run inspect/run.lisp for every live host.

(in-package #:seal)

(defun run-self-test (&key live)
  "Run the crypto vectors, HPKE and EHBP, the negative certificate suite, the trust-store
wiring, TLS 1.2 and TLS 1.3's HelloRetryRequest against a local openssl, and the
connect timeout; with LIVE, one live
handshake too.  Signals an error on any failure so ASDF:TEST-SYSTEM reports it (test-op
ignores what PERFORM returns)."
  (let* ((crypto-failures (+ (run-vectors)
                             (if (run-hpke-vectors) 0 1)
                             (if (run-ehbp-checks) 0 1)))
         (negative-failures (+ (run-negative-tests) (run-trust-store-tests)))
         ;; The live hosts all speak TLS 1.3, so without this the 1.2 key
         ;; exchange is never run at all.  It serves against loopback and skips
         ;; itself, loudly, where there is no openssl to serve with.
         (tls12-failures
           (handler-case (run-tls12)
             (error (e)
               (format t "~%TLS 1.2 check errored: ~a~%" e)
               1)))
         (tls12-failures
           (+ tls12-failures
              (handler-case (run-tls13-hrr)
                (error (e)
                  (format t "~%TLS 1.3 HelloRetryRequest check errored: ~a~%" e)
                  1))))
         (connect-failures (run-connect-timeout))
         (live-failures
           (if (not live)
               0
               (handler-case (run-live :hosts '("example.com"))
                 (error (e)
                   (format t "~%live fetch errored: ~a~%" e)
                   1)))))
    (format t "~%======== self-test: ~d crypto, ~d negative, ~d tls1.2/hrr, ~d connect, ~:[live not run~;~:*~d live failure(s)~] ========~%"
            crypto-failures negative-failures tls12-failures connect-failures
            (and live live-failures))
    (when (plusp (+ crypto-failures negative-failures tls12-failures connect-failures live-failures))
      (error "seal self-test failed"))
    t))
