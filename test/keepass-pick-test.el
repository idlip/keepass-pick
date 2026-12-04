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
                                       "Web/Mail/Example" "-s" "-a" "Password")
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
      (keepass-pick-copy secret "test secret"))
    (should (eq (car kill-ring) secret))
    (should (string-prefix-p "correct ho" (cadr (cadr yank-menu))))
    (should (eq timer-function #'keepass-pick--clear))
    (keepass-pick--clear secret)
    (should-not kill-ring)
    (should (equal yank-menu (list "Select Yank" nil)))
    (should (string-empty-p (string-trim secret "\0*" "\0*")))))

(defmacro keepass-pick-test-with-answers (answers &rest body)
  "Run BODY with ANSWERS as the replies to the prompts, in order.
Also use an empty kill ring."
  (declare (indent 1))
  `(keepass-pick-test-with-password "test"
     (let ((kill-ring nil)
           (kill-ring-yank-pointer nil))
       (cl-letf (((symbol-function 'completing-read)
                  (let ((replies ,answers))
                    (lambda (&rest _) (pop replies))))
                 ((symbol-function 'run-at-time) #'ignore))
         ,@body))))

(ert-deftest keepass-pick-test-password-not-in-messages ()
  "Copying a password never writes it to *Messages*."
  (with-current-buffer (messages-buffer)
    (let ((inhibit-read-only t))
      (erase-buffer)))
  (keepass-pick-test-with-answers (list "Web/Mail/Example" "password")
    (keepass-pick keepass-pick-test-database)
    (should (equal (car kill-ring) keepass-pick-test-secret)))
  (with-current-buffer (messages-buffer)
    (should-not (string-search keepass-pick-test-secret (buffer-string)))))

(ert-deftest keepass-pick-test-deliver-function ()
  "A custom deliver function gets the secret and label, and nothing is copied."
  (let ((delivered nil))
    (keepass-pick-test-with-answers (list "Web/Mail/Example" "password")
      (let ((keepass-pick-deliver-function
             (lambda (secret label)
               (setq delivered (list (copy-sequence secret) label)))))
        (keepass-pick keepass-pick-test-database))
      (should-not kill-ring))
    (should (equal delivered (list keepass-pick-test-secret
                                   "password of Web/Mail/Example")))))

(defmacro keepass-pick-test-with-typing (file &rest body)
  "Run BODY with a type command that writes its input to FILE."
  (declare (indent 1))
  `(let* ((,file (make-temp-file "keepass-pick-typed"))
          (keepass-pick-type-command (list "cp" "/dev/stdin" ,file)))
     (unwind-protect (progn ,@body)
       (delete-file ,file))))

(defun keepass-pick-test-file-text (file)
  "Return the text of FILE."
  (with-temp-buffer
    (insert-file-contents file)
    (buffer-string)))

(ert-deftest keepass-pick-test-type ()
  "Typing sends the secret alone, with no newline, then wipes it."
  (keepass-pick-test-with-typing typed
    (let ((secret (copy-sequence "short")))
      (keepass-pick-type secret "test secret")
      (should (equal (keepass-pick-test-file-text typed) "short"))
      (should (string-empty-p (string-trim secret "\0*" "\0*"))))))

(ert-deftest keepass-pick-test-type-refuses-lines ()
  "Typing refuses a secret with several lines and still wipes it."
  (keepass-pick-test-with-typing typed
    (let ((secret (copy-sequence "line one\nline two")))
      (should-error (keepass-pick-type secret "notes") :type 'user-error)
      (should (equal (keepass-pick-test-file-text typed) ""))
      (should (string-empty-p (string-trim secret "\0*" "\0*"))))))

(ert-deftest keepass-pick-test-prefix-switches-to-typing ()
  "With a prefix argument the copy default types instead."
  (keepass-pick-test-with-typing typed
    (keepass-pick-test-with-answers (list "Web/Mail/Example" "password")
      (keepass-pick keepass-pick-test-database t)
      (should-not kill-ring)
      (should (equal (keepass-pick-test-file-text typed) keepass-pick-test-secret)))))

(ert-deftest keepass-pick-test-action-default-is-password ()
  "The action prompt offers the password as default, so RET RET copies it."
  (let ((default nil))
    (cl-letf (((symbol-function 'completing-read)
               (lambda (_prompt _collection &optional _predicate _require-match
                                _initial _history default-value &rest _)
                 (setq default default-value))))
      (keepass-pick--read-action))
    (should (equal default "password"))))

(ert-deftest keepass-pick-test-notes ()
  "Notes come back with all their lines."
  (keepass-pick-test-with-answers (list "Top" "notes")
    (keepass-pick keepass-pick-test-database)
    (should (equal (car kill-ring) "line one\nline two"))))

(ert-deftest keepass-pick-test-empty-field ()
  "An empty field is an error and copies nothing."
  (keepass-pick-test-with-answers (list "Top" "URL")
    (should (equal (cadr (should-error (keepass-pick keepass-pick-test-database)
                                       :type 'user-error))
                   "Top has no URL"))
    (should-not kill-ring)))

(ert-deftest keepass-pick-test-totp ()
  "The TOTP command copies a six-digit code."
  (keepass-pick-test-with-answers (list "Top")
    (keepass-pick-totp keepass-pick-test-database)
    (should (string-match-p (rx bos (= 6 digit) eos) (car kill-ring)))))

(ert-deftest keepass-pick-test-no-totp-keeps-password ()
  "An entry without TOTP is an error, but the master password stays cached."
  (keepass-pick-test-with-answers (list "Web/Mail/Example")
    (should (equal (cadr (should-error (keepass-pick-totp keepass-pick-test-database)
                                       :type 'user-error))
                   "This entry has no TOTP set up"))
    (should-not kill-ring)
    (should (password-in-cache-p
             (keepass-pick--cache-key keepass-pick-test-database)))))

(ert-deftest keepass-pick-test-attribute-names ()
  "Custom attribute names are listed, without the TOTP secret."
  (keepass-pick-test-with-password "test"
    (should (equal (keepass-pick--attribute-names keepass-pick-test-database "Top")
                   '("Description" "Foo" "PIN")))
    (should-not (keepass-pick--attribute-names keepass-pick-test-database
                                               "Web/Mail/Example"))))

(ert-deftest keepass-pick-test-other-attribute ()
  "A protected custom attribute can be copied."
  (keepass-pick-test-with-answers (list "Top" "other attribute" "PIN")
    (keepass-pick keepass-pick-test-database)
    (should (equal (car kill-ring) "1234"))))

(ert-deftest keepass-pick-test-no-other-attributes ()
  "An entry without custom attributes is an error and copies nothing."
  (keepass-pick-test-with-answers (list "Web/Mail/Example" "other attribute")
    (should (equal (cadr (should-error (keepass-pick keepass-pick-test-database)
                                       :type 'user-error))
                   "Web/Mail/Example has no other attributes"))
    (should-not kill-ring)))

(defmacro keepass-pick-test-with-scratch (database replies &rest body)
  "Run BODY with DATABASE bound to a temporary copy of the fixture.
Answer every prompt with the next element of REPLIES, in order.  The
master password is read only once, as it is cached after the first call."
  (declare (indent 2))
  `(let ((,database (make-temp-file "keepass-pick" nil ".kdbx"))
         (replies ,replies))
     (copy-file keepass-pick-test-database ,database t)
     (unwind-protect
         (cl-letf (((symbol-function 'read-passwd)
                    (lambda (&rest _) (copy-sequence (pop replies))))
                   ((symbol-function 'completing-read)
                    (lambda (&rest _) (pop replies)))
                   ((symbol-function 'read-string)
                    (lambda (&rest _) (pop replies))))
           ,@body)
       (password-cache-remove (keepass-pick--cache-key ,database))
       (delete-file ,database))))

(ert-deftest keepass-pick-test-edit-typed-password ()
  "A typed password is saved, and never appears in the command line."
  (let ((commands nil)
        (make-process (symbol-function 'make-process)))
    (keepass-pick-test-with-scratch database
        (list "test" "Top" "password" "type" "brand new secret")
      (cl-letf (((symbol-function 'make-process)
                 (lambda (&rest arguments)
                   (push (mapcar #'copy-sequence (plist-get arguments :command))
                         commands)
                   (apply make-process arguments))))
        (keepass-pick-edit database))
      (should (equal (keepass-pick--show database "Top" "-s" "-a" "Password")
                     "brand new secret")))
    (dolist (command commands)
      (should-not (member "brand new secret" command)))))

(ert-deftest keepass-pick-test-edit-generated-password ()
  "A generated password replaces the old one."
  (keepass-pick-test-with-scratch database (list "test" "Top" "password" "generate")
    (keepass-pick-edit database)
    (let ((password (keepass-pick--show database "Top" "-s" "-a" "Password")))
      (should-not (equal password "short"))
      (should (= (length password) 32)))))

(ert-deftest keepass-pick-test-edit-user-name ()
  "A user name edit saves the new value."
  (keepass-pick-test-with-scratch database (list "test" "Top" "user name" "robert")
    (keepass-pick-edit database)
    (should (equal (keepass-pick--show database "Top" "-a" "UserName") "robert"))))

(ert-deftest keepass-pick-test-edit-empty-refused ()
  "An empty value is refused, as the CLI cannot clear a field."
  (keepass-pick-test-with-scratch database (list "test" "Top" "user name" "")
    (should (equal (cadr (should-error (keepass-pick-edit database) :type 'user-error))
                   "The CLI cannot clear a field; use the KeePassXC app"))
    (should (equal (keepass-pick--show database "Top" "-a" "UserName") "bob"))))

(ert-deftest keepass-pick-test-write-wipes-password ()
  "A write wipes the new password after the call."
  (keepass-pick-test-with-scratch database (list "test")
    (let ((password (copy-sequence "brand new secret")))
      (keepass-pick--write database password "edit" "-p" "Top")
      (should (string-empty-p (string-trim password "\0*" "\0*"))))))

(ert-deftest keepass-pick-test-add-typed ()
  "An added entry gets the typed password, user name and URL."
  (keepass-pick-test-with-scratch database
      (list "test" "Web/New" "carol" "https://new.example" "type" "added secret")
    (keepass-pick-add database)
    (should (equal (keepass-pick--show database "Web/New" "-s" "-a" "Password")
                   "added secret"))
    (should (equal (keepass-pick--show database "Web/New" "-a" "UserName") "carol"))
    (should (equal (keepass-pick--show database "Web/New" "-a" "URL")
                   "https://new.example"))))

(ert-deftest keepass-pick-test-add-generated ()
  "An added entry can get a generated password and no user name or URL."
  (keepass-pick-test-with-scratch database (list "test" "Generated" "" "" "generate")
    (keepass-pick-add database)
    (should (= (length (keepass-pick--show database "Generated" "-s" "-a" "Password"))
               32))
    (should (equal (keepass-pick--show database "Generated" "-a" "UserName") ""))))

(ert-deftest keepass-pick-test-add-existing ()
  "Adding an entry that exists is a clear error."
  (keepass-pick-test-with-scratch database (list "test" "Top" "" "" "generate")
    (should (equal (cadr (should-error (keepass-pick-add database) :type 'user-error))
                   "Cannot add the entry: it exists, or its group is missing"))))

(ert-deftest keepass-pick-test-add-needs-title ()
  "A group path without a title is refused before any other question."
  (keepass-pick-test-with-scratch database (list "test" "Web/")
    (should (equal (cadr (should-error (keepass-pick-add database) :type 'user-error))
                   "Give the new entry a title"))))

(require 'auth-source)

(defmacro keepass-pick-test-with-auth-source (prompts &rest body)
  "Run BODY with only the keepass-pick backend in `auth-sources'.
Collect the master password prompts in the variable PROMPTS."
  (declare (indent 1))
  `(let ((auth-sources nil)
         (auth-source-backend-parser-functions auth-source-backend-parser-functions)
         (auth-source-do-cache nil)
         (keepass-pick-database keepass-pick-test-database)
         (,prompts nil))
     (password-cache-remove (keepass-pick--cache-key keepass-pick-test-database))
     (cl-letf (((symbol-function 'read-passwd)
                (lambda (prompt &rest _)
                  (push prompt ,prompts)
                  (copy-sequence "test"))))
       (keepass-pick-auth-source-enable)
       ,@body)))

(ert-deftest keepass-pick-test-auth-source-found ()
  "An exact host gives the user name and, on demand, the password."
  (keepass-pick-test-with-auth-source prompts
    (let ((token (car (auth-source-search :host "mail.example.org" :port 587 :max 1))))
      (should (equal (plist-get token :user) "alice"))
      (should (equal (plist-get token :port) 587))
      (should (equal (funcall (plist-get token :secret)) keepass-pick-test-secret))
      (should (string-search "(auth-source: mail.example.org)" (car (last prompts)))))))

(ert-deftest keepass-pick-test-auth-source-exact-host ()
  "A host that is only part of an entry URL finds nothing."
  (keepass-pick-test-with-auth-source _prompts
    (should-not (auth-source-search :host "example.org" :max 1))))

(ert-deftest keepass-pick-test-auth-source-no-results ()
  "A host with no entry finds nothing, without an error."
  (keepass-pick-test-with-auth-source _prompts
    (should-not (auth-source-search :host "nothing.test" :max 1))
    (should (password-in-cache-p (keepass-pick--cache-key keepass-pick-test-database)))))

(ert-deftest keepass-pick-test-auth-source-user ()
  "A host with another user name finds nothing."
  (keepass-pick-test-with-auth-source _prompts
    (should-not (auth-source-search :host "mail.example.org" :user "bob" :max 1))
    (should (auth-source-search :host "mail.example.org" :user "alice" :max 1))))

(ert-deftest keepass-pick-test-auth-source-odd-host ()
  "A host that the search syntax could misread runs no CLI at all."
  (keepass-pick-test-with-auth-source _prompts
    (cl-letf (((symbol-function 'make-process)
               (lambda (&rest _) (error "No CLI call expected"))))
      (should-not (auth-source-search :host "-mail.example.org" :max 1))
      (should-not (auth-source-search :host "mail example" :max 1)))))

(ert-deftest keepass-pick-test-load-changes-nothing ()
  "Loading the package leaves `auth-sources' and its parser hook alone."
  (let ((output (with-temp-buffer
                  (call-process
                   (expand-file-name invocation-name invocation-directory) nil t nil
                   "-Q" "--batch" "-L" (file-name-directory (locate-library "keepass-pick"))
                   "--eval" "(require 'auth-source)"
                   "--eval" "(prin1 (list auth-sources auth-source-backend-parser-functions))"
                   "--eval" "(require 'keepass-pick)"
                   "--eval" "(prin1 (list auth-sources auth-source-backend-parser-functions))")
                  (buffer-string))))
    (should (string-match (rx bos (group (+? anything) ")") (backref 1) eos) output))))

(provide 'keepass-pick-test)
;;; keepass-pick-test.el ends here
