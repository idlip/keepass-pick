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
  :options '(keepass-pick-copy)
  :package-version '(keepass-pick . "0.1.0"))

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

(defun keepass-pick--send (process secret)
  "Write SECRET and a newline to the standard input of PROCESS, then close it."
  (let ((line (concat secret "\n")))
    (unwind-protect (process-send-string process line)
      (clear-string line)))
  (process-send-eof process))

(defun keepass-pick--wait (process)
  "Wait until PROCESS has finished, or signal an error at the time limit."
  (let ((deadline (+ (float-time) keepass-pick-timeout-seconds)))
    (while (process-live-p process)
      (when (> (float-time) deadline)
        (user-error "%s took longer than %d seconds"
                    keepass-pick-program keepass-pick-timeout-seconds))
      (accept-process-output process 0.05))))

(defun keepass-pick--call (arguments secret)
  "Run `keepass-pick-program' with ARGUMENTS and SECRET on standard input.
Return a list (EXIT-STATUS OUTPUT ERRORS)."
  (let* ((default-directory (expand-file-name "~/"))
         (output nil)
         (errors nil)
         (stderr (make-pipe-process
                  :name "keepass-pick-stderr" :noquery t :sentinel #'ignore
                  :filter (lambda (_process chunk) (push chunk errors))))
         (process (make-process
                   :name "keepass-pick" :command (cons keepass-pick-program arguments)
                   :connection-type 'pipe :noquery t :stderr stderr :sentinel #'ignore
                   :filter (lambda (_process chunk) (push chunk output)))))
    (unwind-protect
        (progn
          (keepass-pick--send process secret)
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
   (t
    (format "%s failed with exit status %d" keepass-pick-program status))))

(defun keepass-pick--unlocked-p (status errors)
  "Return non-nil if a call with exit STATUS and ERRORS unlocked the database.
An error about the entry means the master password was right."
  (or (eql status 0)
      (string-search "Could not find entry" errors)
      (string-search "has no TOTP set up" errors)
      (string-search "unknown attribute" errors)))

(defun keepass-pick--run (database command &rest arguments)
  "Run COMMAND on DATABASE with ARGUMENTS and return the standard output.
Unlock DATABASE with the cached master password, or ask for it.  Cache
the password only after a call that unlocked the database."
  (unless (file-exists-p database)
    (user-error "No database file %s" database))
  (let* ((key (keepass-pick--cache-key database))
         (password (password-read (format "Master password for %s: "
                                          (abbreviate-file-name database))
                                  key))
         (cached nil))
    (unwind-protect
        (pcase-let ((`(,status ,output ,errors)
                     (keepass-pick--call
                      (append (list command (expand-file-name database)) arguments)
                      password)))
          (when (keepass-pick--unlocked-p status errors)
            (keepass-pick--cache-password key password)
            (setq cached t))
          (unless (eql status 0)
            (user-error "%s" (keepass-pick--failure-message database status errors)))
          output)
      (unless cached
        (password-cache-remove key)
        (clear-string password)))))

(defun keepass-pick--shadow-group (path)
  "Give the group part of entry PATH the `shadow' face and return PATH."
  (when-let* ((slash (string-match-p (rx "/" (* (not "/")) eos) path)))
    (add-face-text-property 0 (1+ slash) 'shadow t path))
  path)

(defun keepass-pick--entries (database)
  "Return the entry paths in DATABASE, without the groups."
  (let ((lines (split-string (keepass-pick--run database "ls" "-R" "-f") "\n" t)))
    (mapcar #'keepass-pick--shadow-group
            (seq-remove (lambda (line)
                          (or (string-suffix-p "/" line) (equal line "[empty]")))
                        lines))))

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

(defun keepass-pick--deliver-field (database entry label attribute)
  "Deliver ATTRIBUTE of ENTRY in DATABASE, named LABEL in messages.
ATTRIBUTE is an attribute name, or `totp' for the current TOTP code."
  (let ((value (if (eq attribute 'totp)
                   (keepass-pick--show database entry "-t")
                 (keepass-pick--show database entry "-s" "-a" attribute))))
    (when (string-empty-p value)
      (user-error "%s has no %s" entry label))
    (funcall keepass-pick-deliver-function value (format "%s of %s" label entry))))

;;;###autoload
(defun keepass-pick (database)
  "Pick an entry in DATABASE, then pick what to copy.
The copy is removed after `keepass-pick-clear-seconds'."
  (interactive (list (keepass-pick--database)))
  (let* ((entry (keepass-pick--read-entry database))
         (action (keepass-pick--read-action)))
    (if (eq (cdr action) 'other)
        (let ((name (keepass-pick--read-attribute database entry)))
          (keepass-pick--deliver-field database entry name name))
      (keepass-pick--deliver-field database entry (car action) (cdr action)))))

;;;###autoload
(defun keepass-pick-totp (database)
  "Pick an entry in DATABASE and copy its current TOTP code."
  (interactive (list (keepass-pick--database)))
  (keepass-pick--deliver-field database (keepass-pick--read-entry database)
                            "TOTP code" 'totp))

;;;###autoload
(defun keepass-pick-forget-password (database)
  "Remove the cached master password for DATABASE."
  (interactive (list (keepass-pick--database)))
  (password-cache-remove (keepass-pick--cache-key database)))

(provide 'keepass-pick)
;;; keepass-pick.el ends here
