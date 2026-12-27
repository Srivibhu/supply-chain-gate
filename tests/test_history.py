import subprocess

import pytest

from scgate.cli import main
from scgate.scan.history import candidates, scan

VALUE = "3f9a1c0b7e5d" + "48269b0cfa7132de85"      # split so this file is not itself a finding


@pytest.fixture
def repo(tmp_path):
    def git(*a):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    (tmp_path / "config.py").write_text(f'SPOTIFY_CLIENT_SECRET = "{VALUE}"\n')
    git("add", ".")
    git("commit", "-qm", "1")
    (tmp_path / "config.py").write_text('SPOTIFY_CLIENT_SECRET = os.environ["X"]\n')
    git("commit", "-qam", "2")
    return tmp_path


def test_deleted_secret_is_still_found(repo, capsys):
    got = scan(repo)
    assert [(x.name, x.path, x.still_present) for x in got] == [("SPOTIFY_CLIENT_SECRET", "config.py", False)]
    assert main(["history", str(repo)]) == 1
    assert VALUE not in repr(got) + capsys.readouterr().out


def test_shallow_clone_is_refused(repo, tmp_path_factory):
    dest = tmp_path_factory.mktemp("s") / "c"
    subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{repo}", str(dest)], check=True)
    assert main(["history", str(dest)]) == 2


@pytest.mark.parametrize("line", ['SECRET = "your-client-secret-here1"', 'TOKEN_URL = "https://a.example/api/token1"',
                                  'secret = os.environ["CLIENT_SECRET_1"]', 'password = "aaaaaaaaaaaaaaaa1"'])
def test_placeholders_are_quiet(line):
    assert candidates(line) == []


def test_known_formats():
    assert candidates("x = AKIA" + "IOSFODNN7ABCDEFG")[0][0] == "aws-access-key"
