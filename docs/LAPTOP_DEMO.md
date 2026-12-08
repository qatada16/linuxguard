# LinuxGuard laptop SSH setup and live demonstration

Use the laptop's Arch installation. The laptop is the **host**; the imported Debian
VM is the **target**. Auditd and the scenario actions run inside that VM. Python,
collection, detection and the dashboard run on the laptop. The longer experiment
on the PC is independent and is not needed to run this demo.

## 1. Boot the imported VM and check its identity

Open virt-manager, connect to **QEMU/KVM system**, and start your imported VM.
Keep its virtual NIC on libvirt's **default NAT network**. The guest should retain
hostname `linuxguard-target` and user `bonzo` from the exported disk.

In the **VM console**, log in as `bonzo` and run:

```text
hostname
hostname -I
systemctl is-active ssh auditd
id -nG
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Expected: hostname `linuxguard-target`, both services `active`, and `adm` among the
groups. Record the IPv4 address (normally `192.168.122.x`) and the SSH host-key
fingerprint. Do not assume the address is the PC VM's `192.168.122.164`.

The imported disk already contains audit rules and SSH service configuration.
Do not reinstall them or restore `clean-install` as a connection fix.

## 2. Use Bash for the laptop commands in this guide

In the **laptop terminal**, run `bash` once. This guide's variables and conditionals
use Bash; the VM login shell remains Fish. Keep using this terminal so the SSH
agent and `demo_dir` variables remain available.

Set the VM address you just read; substitute its actual address below:

```bash
TARGET_IP=192.168.122.164
```

This is the VM's NAT address, not the PC's `192.168.0.100` file-transfer address.
A plain USB-C connection between the computers is not needed for the demo.

## 3. Create or reuse a dedicated laptop SSH key

```bash
mkdir -p ~/.ssh
chmod 700 ~/.ssh
if [ ! -e ~/.ssh/id_ed25519_linuxguard_laptop ]; then
    ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_linuxguard_laptop -C linuxguard-laptop
fi
```

Choose a passphrase in the terminal. Reuse an existing key at this path; never
agree to overwrite an existing private key. This laptop-specific key does not
replace or require copying the PC's private key.

Install its **public** key in the guest:

```bash
ssh-copy-id -i ~/.ssh/id_ed25519_linuxguard_laptop.pub bonzo@"$TARGET_IP"
```

Before accepting the first host-key prompt, compare its fingerprint to the one
read in the VM console. Enter **bonzo's VM account password** if requested. If a
changed-key warning appears, verify the console fingerprint and address first;
do not disable host-key checking or blindly remove a known-host entry.

If password login is unavailable, display the laptop public key with
`cat ~/.ssh/id_ed25519_linuxguard_laptop.pub`, then append that single public-key
line to `/home/bonzo/.ssh/authorized_keys` using the VM console. Preserve the existing
lines. In the console, `mkdir -p ~/.ssh`, `chmod 700 ~/.ssh`, edit with
`nano ~/.ssh/authorized_keys`, then `chmod 600 ~/.ssh/authorized_keys`.

## 4. Configure the lg alias and unlock the key

On the **laptop**, edit `~/.ssh/config` with `nano ~/.ssh/config`. Add the following
block, or update the existing `Host lg` block rather than creating duplicate entries.
Replace the address with the value from step 1:

```sshconfig
Host lg
    HostName 192.168.122.164
    User bonzo
    IdentityFile ~/.ssh/id_ed25519_linuxguard_laptop
    IdentitiesOnly yes
```

Then run:

```bash
chmod 600 ~/.ssh/config
ssh-add -l >/dev/null 2>&1
agent_status=$?
if [ "$agent_status" -eq 2 ]; then
    eval "$(ssh-agent -s)"
fi
ssh-add ~/.ssh/id_ed25519_linuxguard_laptop
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes lg 'hostname; id -un'
```

The key passphrase unlocks the laptop key. It is different from the VM sudo
password. Expected verification output is `linuxguard-target` and `bonzo`.
Never send either password, a passphrase, or private-key contents in chat.

## 5. Verify audit-log access

Run this on the **laptop**. `sh -s` is intentional because the guest uses Fish:

```bash
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes lg 'sh -s' <<'SH'
systemctl is-active auditd
if test -r /var/log/audit/audit.log; then
    echo AUDIT_READABLE
else
    echo AUDIT_NOT_READABLE
fi
SH
ssh -t lg 'sudo /usr/sbin/auditctl -s'
```

Expect `active`, `AUDIT_READABLE`, `enabled 1`, and `lost 0`. Enter the VM sudo
password in the terminal. If reading fails, check `id -nG` in a new SSH connection;
`bonzo` should already belong to `adm`. Do not work around this by making audit
logs world-readable. If lost is nonzero, investigate before claiming a complete
capture. Repeating VM setup is not a normal connection check.

## 6. Prepare a separate live-demo database

On the **laptop**, enter the project's `code/` directory. If it is cloned at
`~/linuxguard`, that is `cd ~/linuxguard/code`; otherwise use its actual location.

```bash
uv run --locked --inexact python -m linuxguard check-config
mkdir -p data
demo_dir=$(mktemp -d data/demo-XXXXXXXX)
printf 'Live demo folder: %s\n' "$demo_dir"
scp -o BatchMode=yes lg:/etc/passwd "$demo_dir/target-passwd"
ssh -o BatchMode=yes lg 'mkdir -p /home/bonzo/linuxguard-setup'
scp -o BatchMode=yes scenarios/run.py lg:linuxguard-setup/scenario-run.py
uv run --locked --inexact python -m linuxguard pipeline \
    --output "$demo_dir/live.audit" \
    --state "$demo_dir/collector-state.json" \
    --database "$demo_dir/demo.db" \
    --passwd-file "$demo_dir/target-passwd" \
    --detect
```

The first pass imports the VM's existing audit history. It can already contain
alerts; note their count. This is a live-demo workspace, not a clean training
baseline. It is separate from your recorded evaluation database and model.
Use this exact capture/cursor pair for subsequent collection. Do not reset or
reuse the cursor with another capture or after restoring a VM snapshot.

The demo uses rules for a fast, understandable trigger. Show the saved experiment
separately when explaining ML; it does not require retraining during the demo.

## 7. Open the dashboard

In a **second laptop terminal**, from `code/`:

```bash
uv run --locked --inexact streamlit run linuxguard/dashboard/app.py
```

Open `http://localhost:8501`. Choose **Custom database** in the sidebar and enter
the absolute path to the `demo.db` from step 6. In the first terminal,
`realpath "$demo_dir/demo.db"` prints that exact path. Keep the dashboard on Overview.
It reads the database and does not start collection itself.

## 8. Trigger one harmless suspicious action inside the VM

Back in the **first laptop terminal**, run:

```bash
ssh -t lg 'sudo python3 /home/bonzo/linuxguard-setup/scenario-run.py --repeats 1 --gap 0 --only MAL-TMPEXEC'
```

Enter the VM sudo password if requested. This creates and directly executes a
harmless script at `/dev/shm/lg-scenario.sh`, then removes it. It should trigger
**R07: execution from a temporary or world-writable directory**. It is an
inert simulation in the designated VM, not real malware. No real SSH key needs to
be modified for this demonstration.

Wait about 15 seconds for the rule engine's settling delay, then collect again
using the same files:

```bash
uv run --locked --inexact python -m linuxguard pipeline \
    --output "$demo_dir/live.audit" \
    --state "$demo_dir/collector-state.json" \
    --database "$demo_dir/demo.db" \
    --passwd-file "$demo_dir/target-passwd" \
    --detect
```

Do **not** use `--settled` for live SSH collection; it is for finished offline
captures. If the output says events were deferred, wait another 15 seconds and
repeat collection with the same arguments.

## 9. Present the evidence

1. Click **Refresh evidence**; show the updated alert count.
2. Open **Alerts**, select **Rule detections**, and search for `R07`.
3. Choose the newest alert at the current demo time, not an old alert from history.
4. Explain the detection reason: an executable path under `/dev/shm`.
5. Collapse **Alert queue** if you want more room for the selected finding.
6. Show **Event timeline** and the highlighted evidence, then expand **Raw evidence**.
7. Save its status as **Investigating**.
8. In **Explanation**, use **Standard template**, then generate the explanation.
9. Download the Markdown report from **Incident report**.
10. After applying the results update, select **420 runs · original ML** and then
    **420 runs · retrained ML** on the **Evaluation** view to compare the two model
    versions. The original **Recorded evaluation** still shows the historical
    210-run study. The live demonstration is separate from both recorded experiments.

All of this works offline after dependencies are installed. The local-model
option requires a separately running Ollama server and its configured model; keep
Standard template selected unless you have verified local inference beforehand.

## 10. Quick recovery checks

| Symptom | Check |
|---|---|
| Cannot reach the VM | VM is running; NAT NIC is connected; read its current IP in its console |
| Permission denied (publickey) | Laptop key is unlocked; lg alias points to the right key/IP; public key exists in guest authorized_keys |
| Audit log is unreadable | Fresh SSH connection shows bonzo in adm; verify the imported disk is the configured one |
| No new alert | Collector uses the demo files; wait for settling; select the demo DB; clear filters; refresh |
| Alert appears from an old date | You selected an old finding; choose the newest R07 at the demo time |
| No ML alerts during the live demo | This command enables rules only; use the recorded evaluation to show ML |
| Original results disappear | Select Recorded evaluation again; the demo lives in a separate database |

Once this rehearsal works, keep the keys, config, demo paths and working VM state
stable for the presentation. Closing Bash removes that shell's `demo_dir` variable;
you can set it again to the printed folder, preserving the same files.
