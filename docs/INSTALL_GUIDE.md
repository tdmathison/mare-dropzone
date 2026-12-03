# MARE DropZone v1.0 — Ubuntu 26.04 LTS Installation Guide
## 1. Installation architecture
A production installation uses this layout:
```text
                           HTTPS :443
                               │
                               ▼
                         ┌───────────┐
                         │   NGINX   │
                         └─────┬─────┘
                               │
                       127.0.0.1:8000
                               │
                               ▼
                    ┌──────────────────┐
                    │ MARE DropZone    │
                    │ FastAPI/Uvicorn  │
                    └────────┬─────────┘
                             │
               ┌─────────────┴─────────────┐
               │                           │
               ▼                           ▼
    /var/lib/dropzone/dropzone.db   /srv/dropzone/files
              SQLite                 Uploaded files
```

The production paths are:
```text
/opt/dropzone/                       Application code
/opt/dropzone/.venv/                 Python virtual environment

/etc/dropzone/dropzone.env           Application configuration
/etc/dropzone/tls/                   Optional local TLS certificate/key

/var/lib/dropzone/dropzone.db        SQLite database

/srv/dropzone/files/                 Stored files
/srv/dropzone/tmp/                   Temporary upload area

/var/log/dropzone/                   Reserved application log directory

/etc/systemd/system/dropzone.service Systemd service
/etc/nginx/sites-available/dropzone  NGINX configuration
```

Do not run the web application as root.

The installer creates a dedicated system account:
```text
dropzone
```

that runs the application.

## 2. Use a normal administrator account for installation
Log into the Ubuntu server using your normal administrative account.

For example:
```text
ubuntu
administrator
```

The account should have sudo access.

Do not create or log in as the dropzone account manually.

Check:
```bash
whoami
sudo -v
```

You should be logged in as your normal account and be able to use `sudo`.

## 3. Update Ubuntu
Start with a fully updated server:
```bash
sudo apt update
sudo apt full-upgrade -y
```

If a kernel or major system component was updated:

```bash
sudo reboot
```

Log back in after the reboot.

## 4. Install Git
```bash
sudo apt install -y git
```

Verify:
```bash
git --version
```

## 5. Clone the MARE DropZone repository
The Git repository itself does not need to live under /opt.

Use your administrator's home directory as the source/build location.

A good location is:
```bash
~/src/mare-dropzone
```

Create the source directory:
```bash
mkdir -p ~/src
cd ~/src
```

Clone the repository:
```bash
git clone https://github.com/tdmathison/mare-dropzone.git
```

Then:
```bash
cd mare-dropzone
```

Verify:
```bash
ls
```

You should see files such as:
```bash
README.md
LICENSE
requirements.txt
app/
deploy/
docs/
scripts/
```

The important distinction is:
```bash
~/src/mare-dropzone/
```

is the Git checkout.

The installer will copy the production application into:
```bash
/opt/dropzone/
```

Do not manually run production DropZone out of your Git checkout.

## 6. Decide on a hostname
Before generating a certificate, decide how users will reach DropZone.

For example:
```bash
dropzone.example.internal
```

or for a simple local network:
```bash
dropzone.local
```

Using a real resolvable hostname is preferable to accessing DropZone by IP address.

For the rest of this example, we'll use:
```bash
dropzone.example.internal
```

Your DNS server should resolve that hostname to the DropZone server.

For a temporary test environment, you can instead add an entry to the client computer's /etc/hosts:
```bash
192.168.1.50    dropzone.example.internal
```

Replace `192.168.1.50` with the DropZone server's address.

## 7. Create a TLS directory
If you already have a certificate issued by your organization or another CA, skip to Step 9.

For a self-signed certificate:
```bash
sudo mkdir -p /etc/dropzone/tls
sudo chmod 700 /etc/dropzone/tls
```

## 8. Generate a self-signed certificate
Generate a 4096-bit RSA certificate valid for ten years:
```bash
sudo openssl req \
  -x509 \
  -newkey rsa:4096 \
  -sha256 \
  -nodes \
  -days 3650 \
  -keyout /etc/dropzone/tls/dropzone.key \
  -out /etc/dropzone/tls/dropzone.crt \
  -subj "/CN=dropzone.example.internal" \
  -addext "subjectAltName=DNS:dropzone.example.internal"
```

If users may also access DropZone using another hostname or IP address, include those in the SAN.

For example:
```bash
sudo openssl req \
  -x509 \
  -newkey rsa:4096 \
  -sha256 \
  -nodes \
  -days 3650 \
  -keyout /etc/dropzone/tls/dropzone.key \
  -out /etc/dropzone/tls/dropzone.crt \
  -subj "/CN=dropzone.example.internal" \
  -addext "subjectAltName=DNS:dropzone.example.internal,DNS:dropzone,IP:192.168.1.50"
```

Protect the private key:
```bash
sudo chmod 600 /etc/dropzone/tls/dropzone.key
sudo chmod 644 /etc/dropzone/tls/dropzone.crt
```

Verify the certificate:
```bash
sudo openssl x509 \
  -in /etc/dropzone/tls/dropzone.crt \
  -noout \
  -subject \
  -issuer \
  -dates \
  -ext subjectAltName
```

You should see your hostname under:
```text
X509v3 Subject Alternative Name
```

## 9. Run the DropZone installer
Return to the Git repository:
```bash
cd ~/src/mare-dropzone
```

The installer should be run with sudo:
```bash
sudo ./deploy/install.sh \
  --hostname dropzone.example.internal \
  --cert /etc/dropzone/tls/dropzone.crt \
  --key /etc/dropzone/tls/dropzone.key
```

The installer performs the main production setup automatically. Run it from
a checkout outside `/opt/dropzone`. It creates the virtual environment directly
at `/opt/dropzone/.venv`, checks dependencies, and tests the interpreter and
application imports as the `dropzone` service account before starting DropZone.

It installs:
```bash
python3-full
python3-venv
nginx
```

and creates the dedicated service account:
```bash
dropzone
```

It then installs the application under:
```bash
/opt/dropzone
```

and creates:
```bash
/etc/dropzone
/var/lib/dropzone
/srv/dropzone/files
/srv/dropzone/tmp
/var/log/dropzone
```

## 10. Understand account ownership
After installation there are three different concepts to keep separate.

Your normal Linux administrator account:
```text
ubuntu
etc.
```

is used to:
```bash
git clone
git pull
sudo ./deploy/install.sh
sudo ./deploy/update.sh
sudo systemctl ...
sudo nginx -t
```

The Linux system account:
```bash
dropzone
```

runs the application itself.

It should have:
```bash
shell: /usr/sbin/nologin
```

You should not log into the server as dropzone.

Finally, DropZone web users such as:
```text
admin
alice
bob
```

exist only inside the DropZone application database.

They are unrelated to Linux user accounts.

## 11. Review the production configuration
The installer creates:
```bash
/etc/dropzone/dropzone.env
```

Inspect it:
```bash
sudo cat /etc/dropzone/dropzone.env
```

The important settings should resemble:
```bash
DROPZONE_APP_NAME="MARE DropZone"
DROPZONE_ENVIRONMENT=production
DROPZONE_DATABASE_URL=sqlite:////var/lib/dropzone/dropzone.db
DROPZONE_STORAGE_PATH=/srv/dropzone/files
DROPZONE_MAX_UPLOAD_BYTES=10737418240
DROPZONE_UPLOAD_CHUNK_BYTES=1048576
DROPZONE_MAX_PASTE_BYTES=1048576
DROPZONE_SESSION_SECRET=<randomly-generated-secret>
DROPZONE_SESSION_MAX_AGE=43200
DROPZONE_SESSION_HTTPS_ONLY=true
DROPZONE_ALLOWED_HOSTS=dropzone.example.internal
DROPZONE_ENABLE_DOCS=false
```

The installer generates a random session secret automatically.

Do not replace it with a simple password.

The configuration should be owned by:
```bash
root:dropzone
```

with permissions:
```bash
0640
```

Verify:
```bash
sudo ls -l /etc/dropzone/dropzone.env
```

## 12. Review the generated NGINX configuration
The installer creates:
```bash
/etc/nginx/sites-available/dropzone
```

Inspect it:
```bash
sudo cat /etc/nginx/sites-available/dropzone
```

The important portions should resemble:
```bash
server {
    listen 80;
    listen [::]:80;

    server_name dropzone.example.internal;

    return 301 https://$host$request_uri;
}
```

and:
```bash
server {
    listen 443 ssl;
    listen [::]:443 ssl;

    server_name dropzone.example.internal;

    ssl_certificate     /etc/dropzone/tls/dropzone.crt;
    ssl_certificate_key /etc/dropzone/tls/dropzone.key;

    client_max_body_size 10G;

    location / {
        proxy_pass http://127.0.0.1:8000;

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        proxy_request_buffering off;
        proxy_buffering off;
    }
}
```

The NGINX configuration deliberately allows large uploads and prevents NGINX from buffering an entire multi-gigabyte upload before passing it to DropZone.

## 13. Test NGINX
Always test the configuration before restarting or reloading it:
```bash
sudo nginx -t
```

You should see:
```text
syntax is ok
test is successful
```

Then:
```bash
sudo systemctl reload nginx
```

## 14. Verify the DropZone service
Check:
```bash
sudo systemctl status dropzone
```

You should see:
```text
active (running)
```

The service runs approximately as:
```bash
User=dropzone
Group=dropzone
WorkingDirectory=/opt/dropzone
```

and Uvicorn listens only on:
```bash
127.0.0.1:8000
```

It is not exposed directly to the network.

NGINX is the only externally facing HTTP server.

## 15. View DropZone logs
Application stdout/stderr goes to systemd's journal.

View recent logs:
```bash
sudo journalctl -u dropzone
```

Follow logs live:
```bash
sudo journalctl -u dropzone -f
```

For the last 100 lines:
```bash
sudo journalctl -u dropzone -n 100 --no-pager
```

## 16. Create the first DropZone administrator
The initial administrator should be created after the production application has been installed.

Go to:
```bash
cd /opt/dropzone
```

Then run the application CLI as the dropzone service account:
```bash
sudo -u dropzone \
  env DROPZONE_ENV_FILE=/etc/dropzone/dropzone.env \
  /opt/dropzone/.venv/bin/python \
  -m app.cli create-user \
  --username admin
```

You can replace admin with whatever username you prefer.

For example:
```bash
sudo -u dropzone \
  env DROPZONE_ENV_FILE=/etc/dropzone/dropzone.env \
  /opt/dropzone/.venv/bin/python \
  -m app.cli create-user \
  --username jsmith
```

The CLI generates a temporary password.

The user must change that password on first login.

The first bootstrap account receives the Administrator role.

Do not run this using:
```bash
sudo python ...
```

and do not manually manipulate the SQLite database.

Use the application CLI under the `dropzone` account.

## 17. Test the health endpoint
From the server:
```bash
curl https://dropzone.example.internal/api/v1/health
```

Because the certificate is self-signed, curl will initially reject it unless you trust the certificate.

For the first test only:
```bash
curl -k https://dropzone.example.internal/api/v1/health
```

Expected response:
```json
{
  "status": "ok",
  "service": "MARE DropZone",
  "version": "1.0.0"
}
```

Do not make `-k` your normal client configuration.

Trust the certificate instead.

## 18. Trust the self-signed certificate on Ubuntu clients
Copy:
```bash
/etc/dropzone/tls/dropzone.crt
```

from the server to the client.

On the client:
```bash
sudo cp dropzone.crt \
  /usr/local/share/ca-certificates/mare-dropzone.crt
```

Then:
```bash
sudo update-ca-certificates
```

Now:
```bash
curl https://dropzone.example.internal/api/v1/health
```

should work without:
```bash
-k
```

Browsers using the operating system certificate store may also begin trusting the site automatically. Some browsers maintain their own certificate stores and may require additional configuration.

19. Log into DropZone
Browse to:
```
https://dropzone.example.internal/
```

Select LOGIN and enter the administrator account created earlier.

Because it was created with a temporary password, DropZone should require you to set a permanent password.

## 20. Configure application settings
After logging in as an Administrator, review Settings.

By default, uploaded files are wrapped in password-protected ZIP archives.

The defaults are:
```
Protect uploaded files: Enabled
Archive password: infected
```

Hashes shown by DropZone correspond to the original uploaded file, not the encrypted ZIP stored by DropZone.

You can disable this feature or change the default archive password from the Administrator Settings interface.

## 21. Configure users and roles
The bootstrap Administrator can create additional users from:
```
USERS
```

New users receive temporary passwords and must change them at first login.

Roles are managed through:
```
ROLES
```

The built-in roles include:
```
Administrator
User
```

Administrator provides access to all features.

The default User role provides normal file/paste functionality without administrative functions such as user or audit management.

Additional custom roles can be created by selecting feature permissions.

## 22. Production filesystem permissions
The installer creates restrictive permissions such as:
```bash
/etc/dropzone
    root:dropzone
    0750

/etc/dropzone/dropzone.env
    root:dropzone
    0640

/var/lib/dropzone
    dropzone:dropzone
    0750

/srv/dropzone/files
    dropzone:dropzone
    0750

/srv/dropzone/tmp
    dropzone:dropzone
    0750
```

Verify:
```bash
sudo ls -ld \
  /opt/dropzone \
  /etc/dropzone \
  /var/lib/dropzone \
  /srv/dropzone/files \
  /srv/dropzone/tmp
```

Do not make `/srv/dropzone/files` world-readable.

## 23. Recommended dedicated filesystem protection
If /srv/dropzone is its own filesystem, strongly consider mounting it with:
```bash
nodev,nosuid,noexec
```

For example, conceptually:
```bash
/dev/mapper/dropzone-data /srv/dropzone ext4 defaults,nodev,nosuid,noexec 0 2
```

Do not copy that line into /etc/fstab unless it actually matches your storage layout.

The intent is simply that stored uploads should not be executable directly from the filesystem.

## 24. Large-upload storage requirements
DropZone uses:
```bash
/srv/dropzone/tmp
```

as temporary storage for multipart uploads.

This means during an upload you may temporarily need enough disk space for both:
```
incoming temporary file
+
final stored file/archive
```

For example, receiving a 5 GB sample can require significantly more than 5 GB of free space during ingestion.

Monitor:
```bash
df -h /srv/dropzone
```

## 25. Service commands
Restart DropZone:
```bash
sudo systemctl restart dropzone
```

Stop:
```bash
sudo systemctl stop dropzone
```

Start:
```bash
sudo systemctl start dropzone
```

Status:
```bash
sudo systemctl status dropzone
```

Logs:
```bash
sudo journalctl -u dropzone -f
```

NGINX configuration test:
```bash
sudo nginx -t
```

Reload NGINX:
```bash
sudo systemctl reload nginx
```

## 26. Updating DropZone later
Do not edit files directly under:
```bash
/opt/dropzone
```

Treat those as installed application files.

Instead, update your Git checkout:
```bash
cd ~/src/mare-dropzone
```

Then:
```bash
git pull
```

Review the changes/release notes and run:
```bash
sudo ./deploy/update.sh
```

The updater preserves the environment file, database and feature settings,
stored files and VirusTotal credentials, TLS files, and Nginx configuration.
It rebuilds an invalid or relocated virtual environment in place and reloads
systemd to use `/opt/dropzone/.venv/bin/python -m uvicorn` with the existing
arguments. See [Recover from a systemd EXEC error](DEPLOYMENT.md#recover-from-a-systemd-exec-error)
for the remediation and verification commands.

Then verify:
```bash
sudo systemctl status dropzone
```

and:
```bash
curl https://dropzone.example.internal/api/v1/health
```

## 27. Backups
At minimum, back up:
```bash
/var/lib/dropzone/dropzone.db
/srv/dropzone/files/
/etc/dropzone/dropzone.env
```

The first two contain the database and uploaded content.

The environment file contains deployment-specific secrets and configuration and should be protected accordingly.

For the simplest consistent database backup, stop DropZone first:
```bash
sudo systemctl stop dropzone
```

Perform the backup, then:
```bash
sudo systemctl start dropzone
```

Because SQLite uses WAL mode, avoid blindly copying only dropzone.db while the service is actively writing to it.

## 28. Final verification checklist
A completed installation should satisfy:

- [ ] Ubuntu 26.04 fully patched
- [ ] Git repository cloned under a normal administrator's home directory
- [ ] Application installed under /opt/dropzone
- [ ] Dedicated dropzone system account exists
- [ ] dropzone account has no interactive shell
- [ ] SQLite database stored under /var/lib/dropzone
- [ ] Samples stored under /srv/dropzone/files
- [ ] Upload temporary files stored under /srv/dropzone/tmp
- [ ] TLS certificate installed
- [ ] NGINX listening on 443
- [ ] HTTP redirects to HTTPS
- [ ] Uvicorn listening only on 127.0.0.1:8000
- [ ] /etc/dropzone/dropzone.env protected
- [ ] dropzone.service active
- [ ] nginx.service active
- [ ] /api/v1/health returns OK
- [ ] First Administrator account created
- [ ] Administrator forced to replace temporary password
- [ ] Upload/download tested
- [ ] Paste creation tested
- [ ] Self-signed certificate trusted by intended clients

**Account summary**

The most important account distinction during installation is:
```text
Normal Ubuntu sudo user
    │
    ├── clone repository
    ├── run install.sh with sudo
    ├── manage systemd
    ├── manage NGINX
    └── perform upgrades


dropzone Linux system user
    │
    ├── runs Uvicorn/FastAPI
    ├── owns database
    ├── owns uploaded files
    └── runs application CLI when database access is needed


DropZone web Administrator
    │
    ├── logs into website
    ├── manages users
    ├── manages roles
    ├── manages application settings
    └── views administrative features
```

That separation is intentional and should be preserved.

## Optional VirusTotal integration

VirusTotal acquisition starts disabled. Configure it under **Settings → Features**.
For credential precedence, outbound network
requirements, licensing, and the upgrade procedure, see
[the deployment guide](DEPLOYMENT.md#virustotal-acquisition).
