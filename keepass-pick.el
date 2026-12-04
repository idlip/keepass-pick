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

(provide 'keepass-pick)
;;; keepass-pick.el ends here
