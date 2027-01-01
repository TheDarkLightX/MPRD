#!/usr/bin/env python3
"""Offline installer contract tests. No Tau download or license acceptance."""
import hashlib
import os
from pathlib import Path
import pty
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        prefix = work / "local install"
        launcher = prefix / "bin" / "mprd-local"
        log = work / "external"
        fetch = work / "curl"
        fetch.write_text('#!/bin/sh\necho fetch >> "$CALLS"\nexit 99\n')
        fetch.chmod(0o700)
        env = {
            "PATH": str(work) + os.pathsep + os.environ["PATH"],
            "HOME": tmp,
            "MPRD_PREFIX": str(prefix),
            "CALLS": str(log),
        }

        def install(settings, *, console=False):
            master, slave = pty.openpty()
            try:
                return subprocess.run(
                    ["bash", str(ROOT / "tools" / "install-local.sh")],
                    env={**env, **settings},
                    stdin=slave if console else subprocess.DEVNULL,
                    stderr=slave if console else subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    timeout=15,
                    check=False,
                )
            finally:
                os.close(master)
                os.close(slave)

        no_terms = install({})
        assert no_terms.returncode and b"prior agreement" in no_terms.stderr
        wrong = install({"MPRD_TAU_ACCEPTED_LICENSE_SHA256": "0" * 64})
        assert wrong.returncode and b"does not match" in wrong.stderr
        cached = install({"MPRD_TAU_ARCHIVE": str(work / "missing.deb")})
        assert cached.returncode and b"prior agreement" in cached.stderr
        modified = work / "untrusted"
        modified.write_text("untrusted file")
        assert install({"MPRD_TAU_LICENSE_FILE": str(modified)}, console=True).returncode
        assert not launcher.exists() and not log.exists()

        # Stand-ins test launcher routing and notice retention, never policy behavior.
        tau = work / "test runtime"
        tau.write_text('#!/bin/sh\necho "Tau Language Framework version 0.8.6 (fixture)"\n')
        tau.chmod(0o700)
        cli = work / "test cli"
        cli.write_text("""#!/bin/sh
[ "$1" = run ] || exit 1
echo '{"status":"preview","label":"review"}'
""")
        cli.chmod(0o700)
        existing = install({
            "TAU_BIN": str(tau),
            "MPRD_PREBUILT": str(cli),
            "MPRD_PREBUILT_SHA256": hashlib.sha256(cli.read_bytes()).hexdigest(),
        })
        assert existing.returncode == 0, existing.stderr
        assert subprocess.check_output([launcher, "--tau-bin"]).decode().strip() == str(tau)
        notice = subprocess.check_output([launcher, "--license"])
        assert (ROOT / "LICENSE").read_bytes() in notice
        assert b"IDNI/tau-lang/blob/v0.8.6/LICENSE.md" in notice
        before = launcher.read_bytes()
        assert install({}).returncode and launcher.read_bytes() == before
        assert not log.exists()
        print("Installer consent, existing runtime, notices and rollback checks passed")


if __name__ == "__main__":
    main()
