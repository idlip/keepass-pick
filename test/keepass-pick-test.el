;;; keepass-pick-test.el --- Tests for keepass-pick -*- lexical-binding: t; -*-

;;; Commentary:

;; The fixture database test/fixtures/test.kdbx has the throwaway
;; master password "test".

;;; Code:

(require 'ert)
(require 'cl-lib)
(require 'keepass-pick)

(defconst keepass-pick-test-database
  (expand-file-name "fixtures/test.kdbx"
                    (file-name-directory (or load-file-name buffer-file-name))))

(defmacro keepass-pick-test-with-password (password &rest body)
  "Run BODY with an empty cache and PASSWORD as the typed master password."
  (declare (indent 1))
  `(progn
     (password-cache-remove (keepass-pick--cache-key keepass-pick-test-database))
     (cl-letf (((symbol-function 'read-passwd)
                (lambda (&rest _) (copy-sequence ,password))))
       ,@body)))

(ert-deftest keepass-pick-test-database-default ()
  "With no configuration, the database is unset so commands ask."
  (should (null (default-value 'keepass-pick-database))))

(ert-deftest keepass-pick-test-run-right-password ()
  "A right password returns the output and caches the password."
  (keepass-pick-test-with-password "test"
    (should (equal (keepass-pick--run keepass-pick-test-database "ls")
                   "[empty]\n"))
    (should (equal (password-read-from-cache
                    (keepass-pick--cache-key keepass-pick-test-database))
                   "test"))))

(ert-deftest keepass-pick-test-run-wrong-password ()
  "A wrong password signals a clear error and is not cached."
  (keepass-pick-test-with-password "nope"
    (let ((failure (should-error (keepass-pick--run keepass-pick-test-database "ls")
                                 :type 'user-error)))
      (should (string-prefix-p "Wrong master password" (cadr failure))))
    (should-not (password-in-cache-p
                 (keepass-pick--cache-key keepass-pick-test-database)))))

(ert-deftest keepass-pick-test-run-password-not-in-argv ()
  "The master password goes on standard input, never in the command line."
  (let ((commands nil)
        (make-process (symbol-function 'make-process)))
    (keepass-pick-test-with-password "test"
      (cl-letf (((symbol-function 'make-process)
                 (lambda (&rest arguments)
                   (push (mapcar #'copy-sequence (plist-get arguments :command))
                         commands)
                   (apply make-process arguments))))
        (ignore-errors (keepass-pick--run keepass-pick-test-database "ls"))))
    (should commands)
    (dolist (command commands)
      (should-not (member "test" command)))))

(provide 'keepass-pick-test)
;;; keepass-pick-test.el ends here
