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
                   "Top\nWeb/\n"))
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

(defconst keepass-pick-test-secret "correct horse battery staple 2026"
  "The password of Web/Mail/Example in the fixture.
It is longer than `yank-menu-length', so the yank menu shortens it.")

(ert-deftest keepass-pick-test-entries ()
  "The entry list holds entries only, with the group part shadowed."
  (keepass-pick-test-with-password "test"
    (let ((entries (keepass-pick--entries keepass-pick-test-database)))
      (should (equal entries '("Top" "Web/Mail/Example")))
      (should (memq 'shadow (ensure-list (get-text-property 0 'face (cadr entries)))))
      (should-not (get-text-property 9 'face (cadr entries))))))

(ert-deftest keepass-pick-test-show-password ()
  "A password comes back without the newline the CLI adds."
  (keepass-pick-test-with-password "test"
    (should (equal (keepass-pick--show keepass-pick-test-database
                                       "Web/Mail/Example" "Password")
                   keepass-pick-test-secret))))

(ert-deftest keepass-pick-test-copy-then-clear ()
  "Clearing removes the secret from the kill ring and yank menu and wipes it."
  (let ((secret (copy-sequence keepass-pick-test-secret))
        (kill-ring nil)
        (kill-ring-yank-pointer nil)
        (yank-menu (list "Select Yank" nil))
        (timer-function nil))
    (cl-letf (((symbol-function 'run-at-time)
               (lambda (_time _repeat function &rest _arguments)
                 (setq timer-function function))))
      (keepass-pick--copy secret "test secret"))
    (should (eq (car kill-ring) secret))
    (should (string-prefix-p "correct ho" (cadr (cadr yank-menu))))
    (should (eq timer-function #'keepass-pick--clear))
    (keepass-pick--clear secret)
    (should-not kill-ring)
    (should (equal yank-menu (list "Select Yank" nil)))
    (should (string-empty-p (string-trim secret "\0*" "\0*")))))

(ert-deftest keepass-pick-test-password-not-in-messages ()
  "Copying a password never writes it to *Messages*."
  (keepass-pick-test-with-password "test"
    (let ((kill-ring nil)
          (kill-ring-yank-pointer nil))
      (with-current-buffer (messages-buffer)
        (let ((inhibit-read-only t))
          (erase-buffer)))
      (cl-letf (((symbol-function 'completing-read)
                 (lambda (&rest _) "Web/Mail/Example"))
                ((symbol-function 'run-at-time) #'ignore))
        (keepass-pick keepass-pick-test-database))
      (should (equal (car kill-ring) keepass-pick-test-secret))
      (with-current-buffer (messages-buffer)
        (should-not (string-search keepass-pick-test-secret (buffer-string)))))))

(provide 'keepass-pick-test)
;;; keepass-pick-test.el ends here
