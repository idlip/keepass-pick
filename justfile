default:
    @just --list

# Byte-compile with warnings as errors, checkdoc, package-lint, relint, then tests.
check: && test
    #!/usr/bin/env bash
    set -euo pipefail
    elpa=$(mktemp -d)
    trap 'rm -f ./*.elc; rm -rf "$elpa"' EXIT
    test -f tools/lint/relint.el || { echo "tools/lint is missing: copy package-lint.el, relint.el and xr.el there (not tracked in git)"; exit 1; }
    emacs -Q --batch -L . --eval '(setq byte-compile-error-on-warn t)' -f batch-byte-compile *.el
    checkdoc=$(emacs -Q --batch -L . --eval '(dolist (file (file-expand-wildcards "*.el")) (checkdoc-file file))' 2>&1)
    [ -z "$checkdoc" ] || { echo "$checkdoc"; exit 1; }
    emacs -Q --batch -L . -l tools/lint/package-lint.el \
        --eval "(setq package-user-dir \"$elpa\")" \
        --eval '(setq package-lint-main-file "keepass-pick.el")' \
        -f package-lint-batch-and-exit keepass-pick.el
    emacs -Q --batch -L . -l tools/lint/xr.el -l tools/lint/relint.el -f relint-batch *.el

test:
    emacs -Q --batch -L . -l test/keepass-pick-test.el -f ert-run-tests-batch-and-exit

# Rebuild the fixture database from its XML source. Master password: test.
fixture:
    rm -f test/fixtures/test.kdbx
    printf 'test\ntest\n' | keepassxc-cli import -q -p -t 100 test/fixtures/test.xml test/fixtures/test.kdbx 2>/dev/null
