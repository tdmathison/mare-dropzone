import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]

# OS commands are simulated. The environment itself uses a real CPython venv
# with a small pip stub so these tests need neither root nor network access.
COMMAND_SHIM = """
import os
from pathlib import Path
import shutil
import subprocess
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
def log(message):
    with open(os.environ["DEPLOY_TEST_LOG"], "a") as output:
        output.write(message + "\\n")

if name == "python3":
    if args[:2] != ["-m", "venv"]:
        os.execv(sys.executable, [sys.executable, *args])
    venv = Path(args[-1])
    log(f"create venv {venv}")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True)
    python = venv / "bin/python"
    site = Path(subprocess.check_output([python, "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"], text=True).strip())
    (site / "pip").mkdir()
    (site / "pip/__init__.py").touch()
    (site / "pip/__main__.py").write_text('''
import os, sys
from pathlib import Path
with open(os.environ["DEPLOY_TEST_LOG"], "a") as output:
    output.write(f"pip {sys.prefix} {' '.join(sys.argv[1:])}\\\\n")
if sys.argv[1:] == ["install", "-r", "requirements.txt"]:
    assert Path("requirements.txt").is_file()
sys.exit(int(os.environ.get("DEPLOY_TEST_FAILURE") == sys.argv[1]))
''')
    (site / "uvicorn.py").touch()
    (site / "pyzipper.py").touch()
elif name == "install":
    mode = int(args[args.index("-m") + 1], 8)
    dest = Path(args[-1])
    if "-d" in args:
        dest.mkdir(parents=True, exist_ok=True)
    else:
        shutil.copyfile(args[-2], dest)
    dest.chmod(mode)
elif name == "id":
    sys.exit(int(not Path(os.environ["DEPLOY_TEST_ACCOUNT"]).exists()))
elif name == "useradd":
    Path(os.environ["DEPLOY_TEST_ACCOUNT"]).touch()
elif name == "realpath":
    print(Path(args[-1]).resolve())
elif name == "chmod":
    if args[0].startswith("--reference="):
        Path(args[1]).chmod(Path(args[0].split("=", 1)[1]).stat().st_mode & 0o777)
    else:
        os.execv("/bin/chmod", ["/bin/chmod", *args])
elif name == "runuser":
    assert args[:3] == ["-u", "dropzone", "--"]
    action = "import" if args[-1].startswith("import uvicorn") else "execute"
    log(f"service user {action}")
    if os.environ.get("DEPLOY_TEST_FAILURE") == "service_user":
        sys.exit(1)
    os.execvp(args[3], args[3:])
elif name == "systemctl":
    log(f"systemctl {' '.join(args)}")
    if args[0] == "show":
        unit = Path(os.environ["DEPLOY_TEST_UNIT"]).read_text()
        print(next(line.removeprefix("ExecStart=") for line in unit.splitlines() if line.startswith("ExecStart=")))
elif name == "nginx":
    log(f"nginx {' '.join(args)}")
"""


class Deployment:
    def __init__(self, path):
        self.root = path / "server"
        self.checkout = path / "release checkout"
        self.app = self.root / "opt/dropzone"
        self.unit = self.root / "etc/systemd/system/dropzone.service"
        self.nginx = self.root / "etc/nginx/sites-available/dropzone"
        self.enabled_site = self.root / "etc/nginx/sites-enabled/dropzone"
        self.env_file = self.root / "etc/dropzone/dropzone.env"
        self.log = path / "commands"
        self.account = path / "account"
        self.cert = path / "tls cert.crt"
        self.key = path / "tls key.pem"
        self.cert.write_text("certificate fixture")
        self.key.write_text("private key fixture")
        self.log.touch()
        for filename in (self.unit, self.nginx, self.enabled_site):
            filename.parent.mkdir(parents=True, exist_ok=True)

        deploy = self.checkout / "deploy"
        deploy.mkdir(parents=True)
        for source in (REPO_ROOT / "deploy").iterdir():
            if not source.is_file():
                continue
            contents = source.read_text()
            contents = re.sub(r"/(?:opt|etc|var|srv)/", lambda match: f"{self.root}{match[0]}", contents)
            contents = contents.replace("/usr/bin/python3", str(path / "bin/python3"))
            contents = contents.replace("[[ $EUID -ne 0 ]]", "[[ 0 -ne 0 ]]")
            (deploy / source.name).write_text(contents)
        (self.checkout / "requirements.txt").write_text("")
        (self.checkout / "app").mkdir()
        (self.checkout / "app/__init__.py").touch()
        (self.checkout / "app/main.py").write_text(
            "import os\nassert os.environ['DROPZONE_ENV_FILE'] == '/dev/null'\n"
        )
        (self.checkout / "app/cli.py").touch()
        shutil.copytree(REPO_ROOT / "app/static", self.checkout / "app/static")
        (self.checkout / "scripts").mkdir()

        self.commands = path / "bin"
        self.commands.mkdir()
        shim = self.commands / "shim"
        shim.write_text(f"#!{sys.executable}\n{COMMAND_SHIM}")
        shim.chmod(0o755)
        for command in ("python3", "install", "id", "useradd", "realpath", "chmod", "runuser",
                        "systemctl", "nginx", "apt-get", "chown", "flock"):
            (self.commands / command).symlink_to(shim)
        self.env = {
            **os.environ,
            "PATH": f"{self.commands}:{os.environ['PATH']}",
            "DEPLOY_TEST_LOG": str(self.log),
            "DEPLOY_TEST_UNIT": str(self.unit),
            "DEPLOY_TEST_ACCOUNT": str(self.account),
        }

    def run(self, operation, *, failure=""):
        args = []
        if operation == "install":
            args = ["--hostname", "dropzone.example.test", "--cert", self.cert, "--key", self.key]
        return subprocess.run(
            ["bash", self.checkout / f"deploy/{operation}.sh", *args],
            cwd=self.root, env={**self.env, "DEPLOY_TEST_FAILURE": failure},
            capture_output=True, text=True,
        )

    def create_venv(self, destination):
        subprocess.run([self.commands / "python3", "-m", "venv", destination], env=self.env, check=True)

    def existing_files(self):
        self.account.touch()
        self.env_file.parent.mkdir(parents=True)
        self.env_file.write_text("DROPZONE_VIRUSTOTAL_API_KEY=fixture\n")
        self.app.mkdir(parents=True)
        (self.app / "app").mkdir()
        (self.app / "app/main.py").write_text("# previous release\n")
        outdated_css = self.app / "app/static/css/mare.css"
        outdated_css.parent.mkdir(parents=True)
        outdated_css.write_text("/* previous release stylesheet */")
        text = (self.checkout / "deploy/dropzone.service").read_text()
        self.unit.write_text(text.replace("bin/python -m uvicorn", "bin/uvicorn").replace("--port 8000", "--port 8123"))
        self.nginx.write_text("# custom MWS routing and CIDR rules\nlocation /mws/ {}\nallow 192.0.2.0/24;\n")
        self.enabled_site.symlink_to(self.nginx)
        persistent = (
            self.root / "var/lib/dropzone/dropzone.db",
            self.root / "srv/dropzone/files/sample.zip",
            self.root / "srv/dropzone/files/.feature-secrets/key",
        )
        for filename in persistent:
            filename.parent.mkdir(parents=True, exist_ok=True)
            filename.write_text("persistent fixture")
        return {filename: filename.read_bytes() for filename in (self.env_file, self.nginx, *persistent)}


def assert_preflight_before_start(deployment, start):
    trace = deployment.log.read_text()
    launcher = deployment.app / ".venv/bin/python"
    assert f"pip {launcher.parent.parent} install -r requirements.txt" in trace
    assert "service user execute" in trace
    assert trace.index(" check\n") < trace.index("service user import") < trace.index(start)
    assert f"ExecStart={launcher} -m uvicorn app.main:app " in deployment.unit.read_text()
    assert "systemctl daemon-reload" in trace
    for path in ("css/mare.css", "js/dropzone.js"):
        assert (deployment.app / "app/static" / path).read_bytes() == (REPO_ROOT / "app/static" / path).read_bytes()


def test_fresh_install_creates_and_validates_final_venv(tmp_path):
    deployment = Deployment(tmp_path)
    result = deployment.run("install")
    assert result.returncode == 0, result.stderr
    assert f"create venv {deployment.app}/.venv" in deployment.log.read_text()
    assert not (deployment.app / ".venv/bin/uvicorn").exists()
    assert_preflight_before_start(deployment, "systemctl enable --now dropzone.service")
    assert deployment.enabled_site.resolve() == deployment.nginx
    assert f'"{deployment.cert}"' in deployment.nginx.read_text()
    assert deployment.env_file.stat().st_mode & 0o777 == 0o640


@pytest.mark.parametrize("venv_state", ["healthy", "missing", "relocated", "broken", "broken_import"])
def test_update_repairs_venv_and_preserves_customer_files(tmp_path, venv_state):
    deployment = Deployment(tmp_path)
    persistent = deployment.existing_files()
    runtime = deployment.app / ".venv"
    if venv_state == "relocated":
        old_path = tmp_path / "relocated"
        deployment.create_venv(old_path)
        old_path.rename(runtime)
    elif venv_state in {"healthy", "broken", "broken_import"}:
        deployment.create_venv(runtime)
        if venv_state == "broken":
            (runtime / "bin/python").unlink()
        elif venv_state == "broken_import":
            next(runtime.glob("lib/python*/site-packages/uvicorn.py")).write_text("raise ImportError('fixture')\n")
    deployment.log.write_text("")

    result = deployment.run("update")
    assert result.returncode == 0, result.stderr
    assert ("create venv" in deployment.log.read_text()) == (venv_state != "healthy")
    assert_preflight_before_start(deployment, "systemctl start dropzone.service")
    assert "--port 8123" in deployment.unit.read_text()
    assert "ProtectSystem=strict" in deployment.unit.read_text()
    assert all(path.read_bytes() == content for path, content in persistent.items())
    assert "nginx" not in deployment.log.read_text()
    assert deployment.enabled_site.resolve() == deployment.nginx


def test_reinstall_keeps_custom_nginx_site(tmp_path):
    deployment = Deployment(tmp_path)
    persistent = deployment.existing_files()
    result = deployment.run("install")
    assert result.returncode == 0, result.stderr
    assert all(path.read_bytes() == content for path, content in persistent.items())
    assert deployment.enabled_site.resolve() == deployment.nginx


@pytest.mark.parametrize(
    ("failure", "message"),
    [("install", "Could not install dependencies"), ("check", "Dependency validation failed"),
     ("service_user", "Check python3-venv and dropzone access")],
)
def test_deploy_aborts_before_publishing_or_starting(tmp_path, failure, message):
    deployment = Deployment(tmp_path)
    deployment.existing_files()
    result = deployment.run("update", failure=failure)
    assert result.returncode != 0
    assert message in result.stderr
    assert "systemctl start" not in deployment.log.read_text()
    assert (deployment.app / "app/main.py").read_text() == "# previous release\n"


def test_update_refuses_checkout_inside_destination(tmp_path):
    deployment = Deployment(tmp_path)
    deployment.existing_files()
    checkout = deployment.app / "source"
    shutil.move(deployment.checkout, checkout)
    deployment.checkout = checkout
    result = deployment.run("update")
    assert result.returncode != 0
    assert "checkout outside" in result.stderr
    assert not deployment.log.read_text()



def test_failed_rebuild_restores_original_venv(tmp_path):
    deployment = Deployment(tmp_path)
    deployment.existing_files()
    original = tmp_path / "old"
    deployment.create_venv(original)
    (original / "legacy-marker").touch()
    runtime = deployment.app / ".venv"
    original.rename(runtime)
    result = deployment.run("update", failure="check")
    assert "Dependency validation failed" in result.stderr
    assert (runtime / "legacy-marker").is_file()
    assert "systemctl start" not in deployment.log.read_text()
