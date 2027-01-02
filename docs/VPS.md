# Hardening a VPS with the Ansible role

How to apply [`ansible/roles/hardened_web`](../ansible/README.md) to a fresh Ubuntu 24.04 VPS:
the same controls as the lab edge, on a real server with a real domain and a Let's Encrypt
certificate.

**Status:** the role is linted in CI, and CI job `ansible-apply` runs it end to end on a fresh
Ubuntu 24.04 GitHub runner on every pull request (details in
[`ansible/README.md`](../ansible/README.md#how-it-was-checked)). It has **not been run over SSH
against an internet-facing VPS**, and the Let's Encrypt path is untested: this is a lab project
and does not plan a VPS. Treat these steps as reviewed but not proven on a VPS.

> **Before you change SSH or the firewall, open the provider's web console** (also called
> serial console, VNC or recovery console) and log in there once. If a mistake locks you out
> of SSH, the console still works, and it's the only way back in without rebuilding the server.

## What you need

- A fresh **Ubuntu 24.04** VPS, and root or sudo access to it.
- A **DNS A (and AAAA) record** for your domain pointing at the VPS. Let's Encrypt checks it
  over port 80.
- A **control machine** with Ansible: Linux, macOS or WSL. Ansible doesn't run on Windows
  itself. Install it with `python3 -m pip install --user "ansible-core>=2.18,<2.20"`.
- An **ed25519 SSH key** on the control machine (`ssh-keygen -t ed25519`).

## 1. Create the admin user and test a key login

On the VPS, as root (provider console or the first SSH login):

```sh
adduser ops                      # pick any name; it becomes ansible_user
usermod -aG sudo ops
install -d -m 700 -o ops -g ops /home/ops/.ssh
# paste your public key (the .pub file) into authorized_keys:
nano /home/ops/.ssh/authorized_keys
chown ops:ops /home/ops/.ssh/authorized_keys && chmod 600 /home/ops/.ssh/authorized_keys
```

From the control machine, in a **new** terminal: `ssh -t ops@<vps-ip> sudo -v`. Don't go on
until this works. The role turns passwords off, and before it touches sshd it stops itself if
any allowed user has no `authorized_keys`.

## 2. Prepare the control machine

```sh
git clone https://github.com/vuongnguyen-se/application-hardener.git
cd application-hardener/ansible
ansible-galaxy collection install -r requirements.yml
cp inventory.example inventory.ini     # inventory.ini is ignored by git
```

Edit `inventory.ini`: `ansible_host`, `ansible_user`, `domain` and `letsencrypt_email`. For
the first try add `tls_letsencrypt_staging=true`, so mistakes don't use up the Let's Encrypt
rate limit. Then check that Ansible can reach the host:

```sh
ansible -i inventory.ini web -m ping --become --ask-become-pass
```

Add `--ask-become-pass` (`-K`) to every command below if `ops` needs a password for sudo.

## 3. First run, in two steps

Keep your current SSH session open throughout. It survives the sshd restart, and it's your
way back if the new config refuses you.

**Step A: firewall and SSH only.**

```sh
ansible-playbook -i inventory.ini site.yml --limit aegis-vps --tags ufw,sshd
```

Now, in a **third** terminal, log in again: `ssh ops@<vps-ip>`. Close the old sessions only
after this works. If you changed `ssh_port`, use `ssh -p <port>`. The role opens the new port
in ufw before sshd moves to it. After the new login works, set `ansible_port` on the
host line in `inventory.ini` to the new port before starting step B.

**Step B: everything else.**

```sh
ansible-playbook -i inventory.ini site.yml --limit aegis-vps
```

This installs nginx, gets the certificate (webroot challenge on port 80), turns on HTTPS, sets
up fail2ban, updates and sysctl, then runs the `audit` checks. Once the staging certificate
works, set `tls_letsencrypt_staging=false` in the inventory. The role skips issuance
when a certificate already exists. Replace the staging certificate in place on the
VPS using the same certificate name, domain and webroot. For the default webroot:

```sh
sudo certbot certonly --webroot -w /var/www/acme --cert-name example.org -d example.org \
  --server https://acme-v02.api.letsencrypt.org/directory --force-renewal --key-type ecdsa
sudo nginx -t && sudo systemctl reload nginx
```

Replace both occurrences of `example.org` with your domain. Keep the existing files
in place while nginx uses them. Check the certificate from a trusted client before
running step B again.

## 4. Check the result

**Idempotence.** A second run must report `changed=0`:

```sh
ansible-playbook -i inventory.ini site.yml --limit aegis-vps --check --diff
```

Check mode only works once the role has run once, because on a fresh host the packages it
would configure aren't installed yet.

**From your machine:**

```sh
curl -sI http://<domain>/                    # 308 to https
curl -sI https://<domain>/healthz            # 204 with HSTS, CSP, nosniff; Server: nginx
curl -s -o /dev/null -w '%{http_code}\n' https://<domain>/.git/config   # 404
curl -s -o /dev/null -w '%{http_code}\n' -X TRACE https://<domain>/     # 405
ssh -o PubkeyAuthentication=no ops@<vps-ip>  # Permission denied (publickey)
```

**On the VPS:**

```sh
sudo ufw status verbose                      # active; deny (incoming)
sudo fail2ban-client status                  # jails: aegis-nginx, sshd
sudo sshd -T | grep -E 'passwordauth|permitroot|maxauthtries'
systemd-analyze security nginx.service | tail -1
```

For an outside view of TLS, run `testssl.sh <domain>` or the SSL Labs test.

## Docker on the same host

The role doesn't install Docker. If you run the app in a container, publish it on loopback
only (`127.0.0.1:3080:3080`). Docker writes its own iptables rules, and a port published on
all addresses is reachable from the internet **even though ufw denies it**. Why, and how to
filter in the `DOCKER-USER` chain: [`DOCKER-UFW.md`](./DOCKER-UFW.md). If a container publishes
a public port, fail2ban bans through ufw won't stop traffic to it either. Use a jail with
`chain = DOCKER-USER`, as in [`OBSERVABILITY.md`](./OBSERVABILITY.md).

## If something goes wrong

| Problem | What to do |
|---|---|
| Locked out of SSH | Provider console, then `sudo ufw disable` to rule out the firewall. If sshd is the cause, restore the backup the role made: `ls /etc/ssh/sshd_config.*~`, copy it back, then `sudo systemctl restart ssh` |
| Banned yourself | From the console: `sudo fail2ban-client unban <your-ip>`. Add your address to `fail2ban_ignoreip` |
| certbot fails | Check that DNS points at the VPS and port 80 is reachable from outside; `sudo journalctl -u certbot` and `/var/log/letsencrypt/` |
| nginx won't reload | The role runs `nginx -t` before every reload; run it by hand to see the line. The site config is `/etc/nginx/conf.d/aegis.conf` |
| Want to undo the sandbox | Delete `/etc/systemd/system/nginx.service.d/aegis-hardening.conf`, then `sudo systemctl daemon-reload && sudo systemctl restart nginx` |

## Not covered

These need a real VPS, which this lab project does not plan:

- Run the role against a real VPS with `tls_mode=letsencrypt`, then record the recap of both
  runs (`changed=0` on the second) in [`ansible/README.md`](../ansible/README.md).
- An AppArmor profile for nginx, tuned on that host.
