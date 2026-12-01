;;;; run.lisp — run the full seal check: crypto vectors + live interop.  Needs the
;;;; network, so it is run by hand; bin/test runs everything else.
;;;;
;;;;   $LISP --script inspect/run.lisp
;;;;
;;;; Exits non-zero if any vector or any live host fails.

(require :asdf)
(require :sb-bsd-sockets)
;; --script skips the user's init, so whatever normally puts these systems on ASDF's
;; search path isn't here.  Point it at the directory holding this checkout, which holds
;; the sibling natrium and cl-transport checkouts too, the way bin/test does.
(let ((repo (uiop:pathname-parent-directory-pathname
             (uiop:pathname-directory-pathname (or *load-truename* *load-pathname*))))
      (ql (merge-pathnames "quicklisp/setup.lisp" (user-homedir-pathname))))
  (unless (or (find-package "QL") (not (probe-file ql))) (load ql))
  (asdf:initialize-source-registry
   `(:source-registry (:tree ,(uiop:pathname-parent-directory-pathname repo))
                      (:exclude "vendor" "deps" ".claude" ".git") :inherit-configuration)))
(asdf:load-system :seal/test)

(in-package #:seal)
(let ((failures (+ (run-vectors) (if (run-hpke-vectors) 0 1)
                   (if (run-ehbp-checks) 0 1) (run-negative-tests)
                   (run-trust-store-tests) (run-tls12) (run-live))))
  (sb-ext:exit :code (if (zerop failures) 0 1)))
