;;; keepass-pick-test.el --- Tests for keepass-pick -*- lexical-binding: t; -*-

;;; Commentary:

;; The fixture database test/fixtures/test.kdbx has the throwaway
;; master password "test".

;;; Code:

(require 'ert)
(require 'keepass-pick)

(ert-deftest keepass-pick-test-database-default ()
  "With no configuration, the database is unset so commands ask."
  (should (null (default-value 'keepass-pick-database))))

(provide 'keepass-pick-test)
;;; keepass-pick-test.el ends here
