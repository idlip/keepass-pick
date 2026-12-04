;;; keepass-pick.el --- Use a KeePassXC database through completion -*- lexical-binding: t; -*-

;; Copyright (C) 2026 Dilip

;; Author: Dilip | Zororg
;; Assisted-by: Claude:claude-opus-5-5
;; Version: 0.1.0
;; Package-Requires: ((emacs "30.1"))
;; Keywords: convenience
;; URL: https://github.com/idlip/keepass-pick
;; SPDX-License-Identifier: GPL-3.0-or-later

;; This file is not part of GNU Emacs.

;; This program is free software; you can redistribute it and/or modify
;; it under the terms of the GNU General Public License as published by
;; the Free Software Foundation, either version 3 of the License, or
;; (at your option) any later version.

;; This program is distributed in the hope that it will be useful,
;; but WITHOUT ANY WARRANTY; without even the implied warranty of
;; MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
;; GNU General Public License for more details.

;; You should have received a copy of the GNU General Public License
;; along with this program.  If not, see <https://www.gnu.org/licenses/>.

;;; Commentary:

;; Use a KeePassXC database from Emacs through `keepassxc-cli'.
;; Every choice is a `completing-read'.  Pick an entry, then copy a
;; field or a TOTP code.  The copy is removed after a timeout.

;;; Code:

(require 'password-cache)
(eval-when-compile
  (require 'cl-lib)
  (require 'auth-source)
  (require 'url-parse))
(declare-function auth-source-forget-all-cached "auth-source" ())
(declare-function auth-source-backend "auth-source" (&rest slots))
(declare-function url-generic-parse-url "url-parse" (url))
(declare-function slot-value "eieio" (object slot))

(defgroup keepass-pick nil
  "Use a KeePassXC database through completion."
  :group 'applications
  :prefix "keepass-pick-"
  :link '(url-link "https://github.com/idlip/keepass-pick"))

(defcustom keepass-pick-database nil
  "The KeePassXC database file.
If nil, each command asks for the file."
  :type '(choice (const :tag "Ask each time" nil)
                 (file :must-match t))
  :package-version '(keepass-pick . "0.1.0"))

(defcustom keepass-pick-program "keepassxc-cli"
  "The `keepassxc-cli' program, or a wrapper that takes the same arguments."
  :type 'string
  :package-version '(keepass-pick . "0.1.0"))

(defcustom keepass-pick-timeout-seconds 15
  "Stop a `keepassxc-cli' call that runs longer than this many seconds."
  :type 'natnum
  :package-version '(keepass-pick . "0.1.0"))

(defcustom keepass-pick-cache-seconds 300
  "Keep the master password in memory for this many seconds.
If nil, keep it until Emacs exits or `keepass-pick-forget-password'."
  :type '(choice (const :tag "Whole session" nil)
                 (natnum :tag "Seconds"))
  :package-version '(keepass-pick . "0.1.0"))

(defcustom keepass-pick-clear-seconds 30
  "Remove a copied secret from the kill ring and clipboard after this many seconds."
  :type 'natnum
  :package-version '(keepass-pick . "0.1.0"))

(defcustom keepass-pick-deliver-function #'keepass-pick-copy
  "Function that delivers a picked secret.
It gets two arguments: the secret and a label that names it.  The
label never holds a secret.  The function owns the secret string and
should wipe it with `clear-string' when done."
  :type 'function
  :options '(keepass-pick-copy keepass-pick-type)
  :package-version '(keepass-pick . "0.1.0"))

(defcustom keepass-pick-type-command '("wtype" "-s" "300" "-")
  "Program and arguments that type the text on their standard input.
`keepass-pick-type' uses it.  The default waits 300 milliseconds, so
the focus can return to the target window."
  :type '(choice (const :tag "wtype (Wayland)" ("wtype" "-s" "300" "-"))
                 (repeat :tag "Other command" string))
  :package-version '(keepass-pick . "0.1.0"))

(defcustom keepass-pick-generate-arguments nil
  "Extra `keepassxc-cli' arguments for a generated password.
If nil, the CLI makes 32 letters and digits.  For example, the value
\(\"-L\" \"24\" \"-l\" \"-U\" \"-n\" \"-s\") makes 24 characters that also
include special characters.  See the generate command in the
keepassxc-cli manual."
  :type '(repeat string)
  :package-version '(keepass-pick . "0.1.0"))

(defvar keepass-pick--purpose nil
  "Why the master password is needed, shown in its prompt, or nil.")

(defun keepass-pick--database ()
  "Return the database file from the option, or ask for one."
  (or keepass-pick-database
      (read-file-name "KeePassXC database: " nil nil t)))

(defun keepass-pick--cache-key (database)
  "Return the password cache key for DATABASE."
  (concat "keepass-pick:" (expand-file-name database)))

(defun keepass-pick--cache-password (key password)
  "Cache PASSWORD under KEY for `keepass-pick-cache-seconds'."
  (if password-cache
      (let ((password-cache-expiry keepass-pick-cache-seconds))
        (password-cache-add key password))
    (clear-string password)))

(defun keepass-pick--join (chunks)
  "Return the CHUNKS pushed by a process filter as one string.
Clear each chunk, as it may hold a secret."
  (prog1 (apply #'concat (reverse chunks))
    (mapc #'clear-string chunks)))

(defun keepass-pick--send (process text)
  "Write TEXT to the standard input of PROCESS, then close it."
  (process-send-string process text)
  (process-send-eof process))

(defun keepass-pick--wait (process)
  "Wait until PROCESS has finished, or signal an error at the time limit."
  (let ((deadline (+ (float-time) keepass-pick-timeout-seconds)))
    (while (process-live-p process)
      (when (> (float-time) deadline)
        (user-error "%s took longer than %d seconds"
                    (car (process-command process)) keepass-pick-timeout-seconds))
      (accept-process-output process 0.05))))

(defun keepass-pick--call (command input)
  "Run COMMAND, a program and its arguments, with INPUT on standard input.
Return a list (EXIT-STATUS OUTPUT ERRORS)."
  (let* ((default-directory (expand-file-name "~/"))
         (output nil)
         (errors nil)
         (stderr (make-pipe-process
                  :name "keepass-pick-stderr" :noquery t :sentinel #'ignore
                  :filter (lambda (_process chunk) (push chunk errors))))
         (process (make-process
                   :name "keepass-pick" :command command
                   :connection-type 'pipe :noquery t :stderr stderr :sentinel #'ignore
                   :filter (lambda (_process chunk) (push chunk output)))))
    (unwind-protect
        (progn
          (keepass-pick--send process input)
          (keepass-pick--wait process)
          (accept-process-output stderr 0.05)
          (list (process-exit-status process)
                (keepass-pick--join output)
                (keepass-pick--join errors)))
      (delete-process process)
      (delete-process stderr))))

(defun keepass-pick--failure-message (database status errors)
  "Return the message for a failed call on DATABASE.
STATUS is the exit status and ERRORS the standard error text.  Never
include ERRORS in the message."
  (cond
   ((string-search "Invalid credentials" errors)
    (format "Wrong master password for %s" (abbreviate-file-name database)))
   ((string-search "Could not find entry" errors)
    (format "No such entry in %s" (abbreviate-file-name database)))
   ((string-search "has no TOTP set up" errors)
    "This entry has no TOTP set up")
   ((string-search "unknown attribute" errors)
    "This entry has no such attribute")
   ((string-search "Not changing any field" errors)
    "Nothing to change")
   ((string-search "Could not create entry" errors)
    "Cannot add the entry: it exists, or its group is missing")
   (t
    (format "%s failed with exit status %d" keepass-pick-program status))))

(defun keepass-pick--no-results-p (errors)
  "Return non-nil if ERRORS says a search found nothing.
That is an empty answer, not a failure."
  (string-search "No results for that search term" errors))

(defun keepass-pick--unlocked-p (status errors)
  "Return non-nil if a call with exit STATUS and ERRORS unlocked the database.
An error about the entry means the master password was right."
  (or (eql status 0)
      (string-search "Could not find entry" errors)
      (string-search "has no TOTP set up" errors)
      (string-search "unknown attribute" errors)
      (string-search "Not changing any field" errors)
      (string-search "Could not create entry" errors)
      (keepass-pick--no-results-p errors)))

(defun keepass-pick--run (database command &rest arguments)
  "Run COMMAND on DATABASE with ARGUMENTS and return the standard output."
  (apply #'keepass-pick--run-with-input database nil command arguments))

(defun keepass-pick--run-with-input (database input command &rest arguments)
  "Run COMMAND on DATABASE with ARGUMENTS and return the standard output.
Unlock DATABASE with the cached master password, or ask for it.  If
INPUT is non-nil, send it as the next line after the master password.
Cache the password only after a call that unlocked the database."
  (unless (file-exists-p database)
    (user-error "No database file %s" database))
  (let* ((key (keepass-pick--cache-key database))
         (password (password-read (format "Master password for %s%s: "
                                          (abbreviate-file-name database)
                                          (if keepass-pick--purpose
                                              (format " (%s)" keepass-pick--purpose)
                                            ""))
                                  key))
         (line (concat password "\n" input (if input "\n" "")))
         (cached nil))
    (unwind-protect
        (pcase-let ((`(,status ,output ,errors)
                     (keepass-pick--call
                      (append (list keepass-pick-program command
                                    (expand-file-name database))
                              arguments)
                      line)))
          (when (keepass-pick--unlocked-p status errors)
            (keepass-pick--cache-password key password)
            (setq cached t))
          (unless (or (eql status 0) (keepass-pick--no-results-p errors))
            (user-error "%s" (keepass-pick--failure-message database status errors)))
          output)
      (clear-string line)
      (unless cached
        (password-cache-remove key)
        (clear-string password)))))

(defun keepass-pick--shadow-group (path)
  "Give the group part of entry PATH the `shadow' face and return PATH."
  (when-let* ((slash (string-match-p (rx "/" (* (not "/")) eos) path)))
    (add-face-text-property 0 (1+ slash) 'shadow t path))
  path)

(defun keepass-pick--paths (database)
  "Return the paths of all groups and entries in DATABASE.
Group paths end in a slash."
  (remove "[empty]" (split-string (keepass-pick--run database "ls" "-R" "-f") "\n" t)))

(defun keepass-pick--entries (database)
  "Return the entry paths in DATABASE, without the groups."
  (mapcar #'keepass-pick--shadow-group
          (seq-remove (lambda (path) (string-suffix-p "/" path))
                      (keepass-pick--paths database))))

(defun keepass-pick--read-entry (database)
  "Ask for an entry in DATABASE and return its path."
  (let ((entries (keepass-pick--entries database)))
    (unless entries
      (user-error "No entries in %s" (abbreviate-file-name database)))
    (completing-read
     "Entry: "
     (lambda (string predicate action)
       (if (eq action 'metadata)
           '(metadata (category . keepass-pick-entry))
         (complete-with-action action entries string predicate)))
     nil t)))

(defun keepass-pick--show (database entry &rest options)
  "Return the output of `show' with OPTIONS for ENTRY in DATABASE.
Remove the final newline that the CLI adds."
  (let ((output (apply #'keepass-pick--run database "show"
                       (append options (list entry)))))
    (prog1 (if (string-suffix-p "\n" output)
               (substring output 0 -1)
             (copy-sequence output))
      (clear-string output))))

(defun keepass-pick--clear-selections (secret)
  "Give up the clipboard and primary selection if they still hold SECRET.
Leave a selection alone if another program or a later copy owns it."
  (dolist (type '(CLIPBOARD PRIMARY))
    (when (and (gui-backend-selection-owner-p type)
               (equal (gui-get-selection type 'UTF8_STRING) secret))
      (gui-set-selection type nil))))

(defun keepass-pick--clear-yank-menu (secret)
  "Remove SECRET from the variable `yank-menu'.
For a long SECRET the menu holds a new string with its first and last
characters, so wipe that string too."
  (when (boundp 'yank-menu)
    (dolist (item (cdr yank-menu))
      (when (equal (car item) secret)
        (clear-string (cadr item))))
    (setcdr yank-menu (seq-remove (lambda (item) (equal (car item) secret))
                                  (cdr yank-menu)))))

(defun keepass-pick--clear (secret)
  "Remove SECRET from the selections, the yank menu and the kill ring.
Then wipe SECRET, which also wipes the copies that share its string."
  (keepass-pick--clear-selections secret)
  (keepass-pick--clear-yank-menu secret)
  (setq kill-ring (delete secret kill-ring)
        kill-ring-yank-pointer kill-ring)
  (clear-string secret))

(defun keepass-pick-copy (secret label)
  "Copy SECRET to the kill ring and clipboard, and remove it later.
LABEL names the secret in the message."
  ;; A user transform could copy or log the secret, out of reach of the clear.
  (let ((kill-transform-function nil))
    (kill-new secret))
  (run-at-time keepass-pick-clear-seconds nil #'keepass-pick--clear secret)
  (message "Copied %s, clears in %d seconds" label keepass-pick-clear-seconds))

(defconst keepass-pick--actions
  '(("password" . "Password")
    ("user name" . "UserName")
    ("URL" . "URL")
    ("notes" . "Notes")
    ("TOTP code" . totp)
    ("other attribute" . other))
  "Map each action label to the attribute to copy.
The symbol `totp' means the current TOTP code, and `other' means ask
for a custom attribute.")

(defconst keepass-pick--hidden-attributes '("otp" "TOTP Seed" "TOTP Settings")
  "Custom attributes that hold the TOTP secret.  Never offer them.")

(defun keepass-pick--attribute-name (line)
  "Return the attribute name at the start of LINE, or nil."
  (when-let* ((colon (string-search ": " line)))
    (substring line 0 colon)))

(defun keepass-pick--attribute-names (database entry)
  "Return the names of the custom attributes of ENTRY in DATABASE.
They follow the Uuid and Tags lines of `show --all'.  A value with
several lines can add a wrong name, which the CLI then rejects."
  (let* ((output (keepass-pick--run database "show" "--all" entry))
         (lines (split-string output "\n" t)))
    (unwind-protect
        (seq-difference
         (delq nil (mapcar #'keepass-pick--attribute-name
                           (cddr (seq-drop-while
                                  (lambda (line) (not (string-prefix-p "Uuid: " line)))
                                  lines))))
         keepass-pick--hidden-attributes)
      (mapc #'clear-string lines)
      (clear-string output))))

(defun keepass-pick--read-attribute (database entry)
  "Ask for a custom attribute of ENTRY in DATABASE and return its name."
  (let ((names (keepass-pick--attribute-names database entry)))
    (unless names
      (user-error "%s has no other attributes" entry))
    (completing-read "Attribute: " names nil t)))

(defun keepass-pick--read-action ()
  "Ask what to copy and return its entry in `keepass-pick--actions'."
  (assoc (completing-read (format-prompt "Copy" "password")
                          keepass-pick--actions nil t nil nil "password")
         keepass-pick--actions))

(defun keepass-pick-type (secret label)
  "Type SECRET into the focused window with `keepass-pick-type-command'.
LABEL names the secret in messages.  Refuse a SECRET with several
lines, as typing a newline presses Enter."
  (unwind-protect
      (progn
        (when (string-search "\n" secret)
          (user-error "%s has several lines; copy it instead" label))
        (let ((status (car (keepass-pick--call keepass-pick-type-command secret))))
          (unless (eql status 0)
            (user-error "%s failed with exit status %d"
                        (car keepass-pick-type-command) status)))
        (message "Typed %s" label))
    (clear-string secret)))

(defun keepass-pick--deliver-function (switch)
  "Return `keepass-pick-deliver-function', or with SWITCH the other built-in.
The other built-in is `keepass-pick-copy' when the option types, and
`keepass-pick-type' otherwise."
  (cond ((not switch) keepass-pick-deliver-function)
        ((eq keepass-pick-deliver-function #'keepass-pick-type) #'keepass-pick-copy)
        (t #'keepass-pick-type)))

(defun keepass-pick--deliver-field (database entry label attribute deliver)
  "Deliver ATTRIBUTE of ENTRY in DATABASE with the function DELIVER.
LABEL names the attribute in messages.  ATTRIBUTE is an attribute name,
or `totp' for the current TOTP code."
  (let ((value (if (eq attribute 'totp)
                   (keepass-pick--show database entry "-t")
                 (keepass-pick--show database entry "-s" "-a" attribute))))
    (when (string-empty-p value)
      (user-error "%s has no %s" entry label))
    (funcall deliver value (format "%s of %s" label entry))))

;;;###autoload
(defun keepass-pick (database &optional switch)
  "Pick an entry in DATABASE, then pick what to deliver.
Deliver it with `keepass-pick-deliver-function', which copies by
default.  With a prefix argument SWITCH, type instead of copy, or copy
instead of type."
  (interactive (list (keepass-pick--database) current-prefix-arg))
  (let* ((entry (keepass-pick--read-entry database))
         (action (keepass-pick--read-action))
         (deliver (keepass-pick--deliver-function switch)))
    (if (eq (cdr action) 'other)
        (let ((name (keepass-pick--read-attribute database entry)))
          (keepass-pick--deliver-field database entry name name deliver))
      (keepass-pick--deliver-field database entry (car action) (cdr action)
                                   deliver))))

;;;###autoload
(defun keepass-pick-totp (database &optional switch)
  "Pick an entry in DATABASE and deliver its current TOTP code.
With a prefix argument SWITCH, type instead of copy, or copy instead
of type."
  (interactive (list (keepass-pick--database) current-prefix-arg))
  (keepass-pick--deliver-field database (keepass-pick--read-entry database)
                               "TOTP code" 'totp
                               (keepass-pick--deliver-function switch)))

(defconst keepass-pick--edit-fields
  '(("password")
    ("user name" "-u" "UserName")
    ("URL" "--url" "URL")
    ("title" "-t" "Title"))
  "Map each field label to its edit option and attribute name.")

(defun keepass-pick--read-new-password ()
  "Ask whether to type or generate a password.
Return the typed password, or nil to generate one."
  (when (equal (completing-read (format-prompt "New password" "generate")
                                '("generate" "type") nil t nil nil "generate")
               "type")
    (let ((password (read-passwd "New password: " t)))
      (when (string-empty-p password)
        (user-error "Empty password; choose generate instead"))
      password)))

(defun keepass-pick--password-arguments (password)
  "Return the CLI arguments that set the password.
PASSWORD is a typed password, or nil to generate one."
  (if password
      (list "-p")
    (cons "-g" keepass-pick-generate-arguments)))

(defun keepass-pick--write (database password command &rest arguments)
  "Run the write COMMAND on DATABASE with ARGUMENTS.
Send PASSWORD on standard input if it is non-nil, then wipe it."
  (unwind-protect
      (apply #'keepass-pick--run-with-input database password command arguments)
    (when password
      (clear-string password))))

(defun keepass-pick--edit-password (database entry)
  "Set a typed or generated password for ENTRY in DATABASE."
  (let ((password (keepass-pick--read-new-password)))
    (apply #'keepass-pick--write database password "edit"
           (append (keepass-pick--password-arguments password) (list entry)))))

(defun keepass-pick--edit-text (database entry option attribute label)
  "Change ATTRIBUTE of ENTRY in DATABASE with the edit OPTION.
Start from the current value.  LABEL names the field in prompts."
  (let ((value (read-string (format "New %s: " label)
                            (keepass-pick--show database entry "-a" attribute))))
    (when (string-empty-p value)
      (user-error "The CLI cannot clear a field; use the KeePassXC app"))
    (keepass-pick--write database nil "edit" option value entry)))

;;;###autoload
(defun keepass-pick-edit (database)
  "Pick an entry in DATABASE and change its password, user name, URL or title.
A new password is typed twice or generated, and goes to the CLI on
standard input."
  (interactive (list (keepass-pick--database)))
  (let* ((entry (keepass-pick--read-entry database))
         (label (completing-read (format-prompt "Change" "password")
                                 keepass-pick--edit-fields nil t nil nil "password"))
         (field (cdr (assoc label keepass-pick--edit-fields))))
    (if field
        (apply #'keepass-pick--edit-text database entry (append field (list label)))
      (keepass-pick--edit-password database entry))
    (message "Changed %s of %s" label entry)))

(defun keepass-pick--read-new-entry (database)
  "Ask for the path of a new entry in DATABASE, completing group names."
  (let ((path (completing-read
               "New entry (Group/Title): "
               (seq-filter (lambda (path) (string-suffix-p "/" path))
                           (keepass-pick--paths database)))))
    (when (or (string-empty-p path) (string-suffix-p "/" path))
      (user-error "Give the new entry a title"))
    path))

(defun keepass-pick--option (option value)
  "Return the list (OPTION VALUE), or nil if VALUE is empty."
  (unless (string-empty-p value)
    (list option value)))

;;;###autoload
(defun keepass-pick-add (database)
  "Add an entry to DATABASE with a user name, URL and password.
The user name and URL may be empty.  The password is typed twice or
generated, and goes to the CLI on standard input."
  (interactive (list (keepass-pick--database)))
  (let* ((entry (keepass-pick--read-new-entry database))
         (user-name (read-string "User name: "))
         (url (read-string "URL: "))
         (password (keepass-pick--read-new-password)))
    (apply #'keepass-pick--write database password "add"
           (append (keepass-pick--option "-u" user-name)
                   (keepass-pick--option "--url" url)
                   (keepass-pick--password-arguments password)
                   (list entry)))
    (message "Added %s" entry)))

(defun keepass-pick--search-term-p (host)
  "Return non-nil if HOST is safe as a `keepassxc-cli' search term.
Allow letters, digits, dots and hyphens.  A leading hyphen would
exclude the term instead of searching for it."
  (and (stringp host)
       (string-match-p (rx bos alnum (* (in alnum ".-")) eos) host)))

(defun keepass-pick--search (database term)
  "Return the paths of the entries in DATABASE that match the search TERM."
  (split-string (keepass-pick--run database "search" term) "\n" t))

(defun keepass-pick--url-host (url)
  "Return the host of URL, or nil.  Read a URL without a scheme as https."
  (require 'url-parse)
  (unless (string-empty-p url)
    (url-host (url-generic-parse-url
               (if (string-search "://" url) url (concat "https://" url))))))

(defun keepass-pick--user-match-p (wanted user-name)
  "Return non-nil if USER-NAME fits WANTED, a user name, a list of them, t or nil."
  (or (memq wanted '(nil t))
      (member user-name (ensure-list wanted))))

(defun keepass-pick--auth-source-token (database path host user port)
  "Return an auth-source token for entry PATH in DATABASE, or nil.
The search matches parts of words, so check here that the URL host or
the title of the entry is HOST, and that its user name fits USER."
  (pcase-let ((`(,user-name ,url)
               (split-string (keepass-pick--show database path "-a" "UserName" "-a" "URL")
                             "\n")))
    (when (and (or (string-equal-ignore-case (or (keepass-pick--url-host url) "") host)
                   (string-equal-ignore-case (file-name-nondirectory path) host))
               (keepass-pick--user-match-p user user-name))
      (list :host host
            :user user-name
            :port (if (consp port) (car port) port)
            :secret (lambda ()
                      (let ((keepass-pick--purpose (format "auth-source: %s" host)))
                        (keepass-pick--show database path "-s" "-a" "Password")))))))

(cl-defun keepass-pick--auth-source-search (&key backend host user port max
                                                 &allow-other-keys)
  "Return at most MAX auth-source tokens that match HOST, USER and PORT.
BACKEND holds the database file as its source.  Ignore a HOST that is
not a plain host name, such as t."
  (let ((database (slot-value backend 'source))
        (tokens nil))
    (dolist (host (ensure-list host))
      (when (keepass-pick--search-term-p host)
        (let ((keepass-pick--purpose (format "auth-source: %s" host)))
          (dolist (path (keepass-pick--search database host))
            (when (< (length tokens) max)
              (when-let* ((token (keepass-pick--auth-source-token
                                  database path host user port)))
                (push token tokens)))))))
    (nreverse tokens)))

(defun keepass-pick--auth-source-parse (entry)
  "Return the keepass-pick backend if ENTRY of `auth-sources' names it."
  (when (and (eq entry 'keepass-pick) keepass-pick-database)
    (auth-source-backend :source (expand-file-name keepass-pick-database)
                         :type 'keepass-pick
                         :search-function #'keepass-pick--auth-source-search)))

;;;###autoload
(defun keepass-pick-auth-source-enable ()
  "Let auth-source read passwords from `keepass-pick-database'.
Add the backend at the end of `auth-sources', so the sources already
there answer first."
  (interactive)
  (unless keepass-pick-database
    (user-error "Set `keepass-pick-database' first"))
  (require 'auth-source)
  (add-hook 'auth-source-backend-parser-functions #'keepass-pick--auth-source-parse)
  (add-to-list 'auth-sources 'keepass-pick t)
  (auth-source-forget-all-cached))

;;;###autoload
(defun keepass-pick-forget-password (database)
  "Remove the cached master password for DATABASE."
  (interactive (list (keepass-pick--database)))
  (password-cache-remove (keepass-pick--cache-key database)))

(provide 'keepass-pick)
;;; keepass-pick.el ends here
