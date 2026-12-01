;;;; connect-timeout.lisp — a connect that nobody answers must end, at TIMEOUT.
;;;;
;;;; MAKE-SOCKET-TRANSPORT's :TIMEOUT used to bound only each recv, and the connect before
;;;; it waited as long as the kernel did: forever, behind a firewall holding the SYN.  So
;;;; (seal.http:request ... :timeout 5) to a host a per-application firewall was asking about
;;;; never returned, and every caller above it -- operandi's attestation fetch -- hung with it.
;;;;
;;;; 10.255.255.1 is not routed on the public internet, so a SYN to it usually goes nowhere:
;;;; the case under test.  On a network that answers it with an ICMP unreachable instead the
;;;; connect fails fast, which also passes.  What must not happen is the call not returning:
;;;; it runs on its own thread, and the suite gives it TIMEOUT + 6 s before calling it hung.

(in-package #:seal)

(defun run-connect-timeout (&key (host "10.255.255.1") (port 443) (timeout 2))
  "Failures: 1 if connecting to HOST:PORT with TIMEOUT has not returned TIMEOUT + 6 s later."
  (format t "~%== a connect nobody answers ends at its timeout (~a:~d, ~ds) ==~%" host port timeout)
  (let* ((outcome nil)
         (t0 (get-internal-real-time))
         (th (sb-thread:make-thread
              (lambda ()
                (setf outcome
                      (handler-case (progn (transport-close (make-socket-transport host port :timeout timeout))
                                           :connected)
                        (error (e) (list :error (princ-to-string e))))))
              :name "seal-connect-timeout"))
         (finished (handler-case (progn (sb-thread:join-thread th :timeout (+ timeout 6)) t)
                     (sb-thread:join-thread-error () nil)))
         (secs (/ (- (get-internal-real-time) t0) internal-time-units-per-second)))
    (cond ((not finished)
           (ignore-errors (sb-thread:terminate-thread th))
           (format t "  FAIL still connecting after ~,1fs: the timeout does not bound the connect~%" secs)
           1)
          (t
           (format t "  PASS returned after ~,1fs: ~a~%" secs
                   (if (eq outcome :connected) "it connected" (second outcome)))
           0))))
