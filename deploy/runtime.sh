# Shared by the Ubuntu installer and updater. Both callers use set -euo pipefail.

# Keep dependency and import checks isolated from the invoking shell's Python.
unset PYTHONHOME PYTHONPATH

APP_DIR=/opt/dropzone
SYSTEM_PYTHON=/usr/bin/python3
VENV_DIR="$APP_DIR/.venv"
VENV_PYTHON="$VENV_DIR/bin/python"
ENV_FILE=/etc/dropzone/dropzone.env
UNIT_FILE=/etc/systemd/system/dropzone.service
SERVICE=dropzone.service
SERVICE_USER=dropzone
STAGING_DIR=""

fail() {
    echo "DropZone deployment: $*" >&2
    exit 1
}

path_exists() {
    [[ -e "$1" || -L "$1" ]]
}

check_deployment_paths() {
    local destination
    destination="$(realpath -m -- "$APP_DIR")"
    case "$REPO_ROOT/" in
        "$destination/"*) fail "Run this script from a checkout outside $APP_DIR." ;;
    esac
    case "$destination/" in
        "$REPO_ROOT/"*) fail "The deployment destination must be outside the release checkout." ;;
    esac
    [[ ! -L "$APP_DIR" ]] || fail "$APP_DIR must be a real directory."
    [[ -d "$REPO_ROOT/app" && -d "$REPO_ROOT/scripts" && -f "$REPO_ROOT/requirements.txt" &&
       -f "$REPO_ROOT/deploy/dropzone.service" ]] || fail "The release checkout is incomplete."
    [[ ! -L "$REPO_ROOT/app" && ! -L "$REPO_ROOT/scripts" && ! -L "$REPO_ROOT/requirements.txt" &&
       ! -L "$REPO_ROOT/deploy/dropzone.service" ]] || fail "Release entry points must not be symlinks."
}

cleanup_staging() {
    if [[ -n "$STAGING_DIR" ]]; then
        rm -rf -- "$STAGING_DIR"
    fi
}

stage_release() {
    install -d -o root -g root -m 0755 "$APP_DIR"
    exec 9<"$APP_DIR"
    flock -n 9 || fail "Another installation or update is in progress."
    STAGING_DIR="$(mktemp -d "$APP_DIR/.release.XXXXXX")"
    trap cleanup_staging EXIT
    cp -a -- "$REPO_ROOT/app" "$REPO_ROOT/scripts" "$STAGING_DIR/"
    install -m 0644 "$REPO_ROOT/requirements.txt" "$STAGING_DIR/requirements.txt"
    chown -R root:root "$STAGING_DIR"
    chmod -R a+rX,go-w "$STAGING_DIR"
    chmod 0755 "$STAGING_DIR"
}

stop_existing_service() {
    if path_exists "$UNIT_FILE"; then
        systemctl stop "$SERVICE" || fail "Could not stop $SERVICE. Check systemctl status $SERVICE."
    fi
}

venv_is_valid() {
    local creation_command
    [[ -d "$VENV_DIR" && ! -L "$VENV_DIR" &&
       -f "$VENV_DIR/pyvenv.cfg" && -x "$VENV_PYTHON" ]] || return 1

    # CPython records the original creation path. Python itself can still run
    # in a moved venv even when its generated command wrappers cannot.
    creation_command="$(sed -n 's/^command = //p' "$VENV_DIR/pyvenv.cfg")"
    [[ "$creation_command" == *" -m venv "*" $VENV_DIR" ||
       "$creation_command" == *" -m venv $VENV_DIR" ]] || return 1
    "$VENV_PYTHON" -I -c '
import sys
from pathlib import Path

assert sys.prefix != sys.base_prefix
assert Path(sys.prefix).resolve() == Path(sys.argv[1]).resolve()
# ProtectHome hides these paths inside the service even if runuser can read them.
protected = (Path("/home"), Path("/root"), Path("/run/user"))
for location in (sys.executable, sys.base_prefix):
    assert not any(Path(location).resolve().is_relative_to(path) for path in protected)
' "$VENV_DIR" >/dev/null 2>&1 &&
        "$VENV_PYTHON" -m pip --version >/dev/null 2>&1 &&
        runuser -u "$SERVICE_USER" -- "$VENV_PYTHON" -I -c 'pass' >/dev/null 2>&1
}

install_dependencies() (
    umask 022
    cd "$STAGING_DIR" && "$VENV_PYTHON" -m pip install -r requirements.txt
)

validate_dependencies() (
    cd "$STAGING_DIR" &&
        "$VENV_PYTHON" -m pip check &&
        # systemd reads the production environment file before dropping privileges.
        runuser -u "$SERVICE_USER" -- env DROPZONE_ENV_FILE=/dev/null \
            "$VENV_PYTHON" -B -c 'import uvicorn, pyzipper, app.main, app.cli'
)

prepare_runtime() {
    local backup_dir=""
    local install_error="Could not install dependencies. Check pip output and package-index access."
    local validation_error="Dependency validation failed. Check pip check output and the application import traceback above."

    if venv_is_valid; then
        install_dependencies || runtime_failed "" "$install_error"
        if validate_dependencies; then
            return
        fi
        echo "The existing environment failed validation. Retrying with a clean environment."
    fi

    if path_exists "$VENV_DIR"; then
        echo "Rebuilding invalid virtual environment at $VENV_DIR."
        backup_dir="$(mktemp -d "$APP_DIR/.venv-backup.XXXXXX")"
        mv -- "$VENV_DIR" "$backup_dir/venv" ||
            fail "Could not move the invalid environment to $backup_dir."
    else
        echo "Creating virtual environment at $VENV_DIR."
    fi
    if ! (umask 022; "$SYSTEM_PYTHON" -m venv "$VENV_DIR") || ! venv_is_valid; then
        runtime_failed "$backup_dir" "Could not create an executable environment. Check python3-venv and $SERVICE_USER access."
    fi

    install_dependencies || runtime_failed "$backup_dir" "$install_error"
    validate_dependencies || runtime_failed "$backup_dir" "$validation_error"
    if [[ -n "$backup_dir" ]]; then
        rm -rf -- "$backup_dir"
    fi
}

runtime_failed() {
    local backup_dir="$1" message="$2"
    if [[ -n "$backup_dir" ]]; then
        if rm -rf -- "$VENV_DIR" && mv -- "$backup_dir/venv" "$VENV_DIR"; then
            rmdir -- "$backup_dir"
        else
            fail "$message The original environment is backed up at $backup_dir/venv."
        fi
    fi
    fail "$message DropZone was not started."
}

publish_release() {
    local entry
    for entry in app scripts requirements.txt; do
        if path_exists "$APP_DIR/$entry"; then
            mv -- "$APP_DIR/$entry" "$STAGING_DIR/previous-$entry" ||
                fail "Could not move $APP_DIR/$entry aside."
        fi
        if ! mv -- "$STAGING_DIR/$entry" "$APP_DIR/$entry"; then
            if path_exists "$STAGING_DIR/previous-$entry"; then
                if ! mv -- "$STAGING_DIR/previous-$entry" "$APP_DIR/$entry"; then
                    trap - EXIT
                    fail "Could not publish $entry. The previous copy is in $STAGING_DIR."
                fi
            fi
            fail "Could not publish $entry. DropZone was not started."
        fi
    done
}

configure_service() {
    local exec_start unit_update
    if ! path_exists "$UNIT_FILE"; then
        install -o root -g root -m 0644 "$REPO_ROOT/deploy/dropzone.service" "$UNIT_FILE"
    elif [[ -f "$UNIT_FILE" ]] && grep -q "^ExecStart=$VENV_DIR/bin/uvicorn " "$UNIT_FILE"; then
        [[ ! -L "$UNIT_FILE" ]] ||
            fail "Update ExecStart in the target of $UNIT_FILE to use $VENV_PYTHON -m uvicorn, then rerun."
        unit_update="$(mktemp "${UNIT_FILE}.XXXXXX")"
        sed "s|^ExecStart=$VENV_DIR/bin/uvicorn |ExecStart=$VENV_PYTHON -m uvicorn |" "$UNIT_FILE" > "$unit_update"
        chmod --reference="$UNIT_FILE" "$unit_update"
        chown --reference="$UNIT_FILE" "$unit_update"
        mv -- "$unit_update" "$UNIT_FILE"
    fi
    systemctl daemon-reload || fail "Could not reload systemd. Check the installed unit."
    exec_start="$(systemctl show --property=ExecStart --value "$SERVICE")" ||
        fail "Could not inspect the effective ExecStart for $SERVICE."
    [[ "$exec_start" == *"$VENV_PYTHON -m uvicorn "* ]] ||
        fail "Set the effective ExecStart in $UNIT_FILE or its drop-ins to $VENV_PYTHON -m uvicorn, preserving its arguments, and rerun."
}
