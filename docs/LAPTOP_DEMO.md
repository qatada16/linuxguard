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

## 11. Dashboard speaking sequence (saved evidence, no SSH required)

Allow about five minutes. Start Streamlit from `code/` as in step 7. Select
**420 runs · original ML**. Describe this as a saved experiment, not a live feed.

1. **Overview:** “The capture contains 9,657 normalized audit events, 220 rule
   alerts and 83 ML-window alerts. Alerts are findings; these counts are different
   from the number of scenario runs detected.”
2. **Alerts:** choose Rule detections and search `R01` (press Enter). Select a
   shadow-file finding and collapse Alert queue. “Here, `/usr/bin/cat` opened
   `/etc/shadow`. R01 flags successful reads by programs outside its allowlist.
   This was a controlled lab action; the alert needs investigation.”
3. **Event timeline**, then **Raw evidence:** “Highlighted rows directly support
   the finding. Nearby activity gives context. The original audit records show
   the executable, syscall and path.” Expand a raw event.
4. **Explanation:** choose Standard template, then Generate explanation.
   “Explanation is separate from detection. The template works offline; local
   AI is optional.” **Incident report:** preview/download the report. Change an
   alert to Investigating only if you want to demonstrate status management;
   this changes its workflow status, not the saved experiment labels.
5. **Evaluation:** show 420 runs / 21 types / 220 malicious / 200 benign.
   Point to Additional malicious runs caught = 8 and Additional benign runs
   flagged = 22. The original hybrid detected 188 malicious runs versus 180
   with rules, at the cost of 22 benign-run flags.
6. Change Evidence workspace to **420 runs · retrained ML** while remaining on
   Evaluation. The corresponding increments are 0 and 8. “The longer baseline
   reduced benign flags from 22 to eight, but lost the eight extra detections.”
   Open Per-scenario findings: original ML-ENUM 5/20 and ML-BINBURST 3/20;
   retrained model 0/20 for both. Both workspaces use the same test capture.
7. End with the limitation: “The unit is an attributed scenario run. Sixty-second
   ML windows span multiple scenarios, so nearest-start matching is approximate.
   This is a scripted lab comparison, not production detection accuracy.”

| Same 420-run cohort | TP | FP | FN | Precision | Recall | FPR |
|---|---|---|---|---|---|---|
| Rules only | 180 | 0 | 40 | 100.0% | 81.8% | 0.0% |
| Rules + original ML | 188 | 22 | 32 | 89.5% | 85.5% | 11.0% |
| Rules + retrained ML | 180 | 8 | 40 | 95.7% | 81.8% | 4.0% |

Precision asks how many flagged runs were malicious; recall asks how many malicious
runs were flagged; FPR asks how many benign runs were flagged. For example, the
retrained combination gives 180/188 precision, 180/220 recall and 8/200 FPR.
The 95.7% value belongs to rules plus ML, not ML alone. The 63.6% reduction is
`(22 - 8) / 22` in benign-run flags; it does not establish that duration caused
the change. The original 210-run study remains separate.

## 12. Fresh manual demo without SSH or the scenario runner

This route generates a fresh event in the VM console, exports an audit snapshot
over the VM's default NAT network, and detects it on the laptop. It is a **fresh
manual action followed by batch import**, not continuous SSH collection. It needs
no Internet, but the laptop must be able to reach the VM NAT IP. Rehearse this
before presenting. The existing SSH route in steps 1–9 is still available later.

### A. Generate the action in the virt-manager VM console

Log in as bonzo. Enter Bash because the default shell is Fish:

```bash
bash
hostname -I
systemctl is-active auditd
sudo /usr/sbin/auditctl -s
```

Check that auditing is enabled; investigate any lost-record count before making
a capture-completeness claim. Note the VM's current IPv4 address.

Then manually copy and execute the harmless `true` program from a temporary path:

```bash
demo_bin_dir=$(mktemp -d /tmp/linuxguard-demo.XXXXXXXX)
cp /usr/bin/true "$demo_bin_dir/demo-process"
date -u
"$demo_bin_dir/demo-process"
echo "Exit status: $?"
```

Expected exit status: 0. It produces no output and makes no attack; R07 should flag
the successfully executed `/tmp/.../demo-process` path. This uses no scenario
automation or test script. If execution fails with Permission denied, check
`findmnt -T /tmp -no OPTIONS` for `noexec`; do not claim a successful execution.
Use the already-rehearsed SSH demo or saved findings if you cannot resolve it.

Wait about 15 seconds, then export recent execution events. `ausearch --raw`
preserves records for subsequent machine processing; `recent` means ten minutes.
Use the VM's real address in the assignment, not necessarily the example below.

```bash
demo_export=$(mktemp -d /tmp/linuxguard-export.XXXXXXXX)
sudo /usr/sbin/ausearch -k lg_exec -ts recent --raw > "$demo_export/target.audit"
cp /etc/passwd "$demo_export/target-passwd"
VM_IP=192.168.122.164
python3 -m http.server 8766 --bind "$VM_IP" --directory "$demo_export"
```

Leave this VM terminal open while downloading. Serve only this temporary folder
on the VM's lab NAT address. If ausearch reports no matches or an error, stop and
verify audit rules (`sudo /usr/sbin/auditctl -l`) rather than importing an empty
or error file. This export contains recent execution events only; it is not the
full experiment or an ML evaluation.

### B. Import on the laptop

In a laptop terminal, enter Bash and the project's `code/` directory. Set the same
VM address, then run:

```bash
bash
# cd to your actual project/code directory before continuing
VM_IP=192.168.122.164
demo_dir=$(mktemp -d data/manual-demo-XXXXXXXX)
curl --fail --show-error "http://$VM_IP:8766/target.audit" -o "$demo_dir/target.audit"
curl --fail --show-error "http://$VM_IP:8766/target-passwd" -o "$demo_dir/target-passwd"
uv run --locked --inexact python -m linuxguard pipeline \
    --file "$demo_dir/target.audit" \
    --output "$demo_dir/imported.audit" \
    --state "$demo_dir/cursor.json" \
    --database "$demo_dir/demo.db" \
    --passwd-file "$demo_dir/target-passwd" \
    --host linuxguard-target \
    --detect --settled
realpath "$demo_dir/demo.db"
```

Here `--settled` is appropriate because the input file is a completed exported
snapshot; it remains inappropriate for live SSH collection. Input and output are
different files. The unique directory preserves recorded evaluation data.

### C. Show the finding

In the dashboard choose **Custom database**, paste the printed absolute path,
and open **Alerts**. Search `R07` and press Enter. Select the finding whose path
contains your unique `linuxguard-demo` folder and whose UTC time matches the
manual action. Show its reason and expanded raw event. Refresh if necessary.

Say: “I executed a harmless binary from a temporary directory manually. Auditd
recorded that real action, and LinuxGuard detected its path under R07. I imported
the capture manually because SSH collection is not configured on this laptop.”

The `pipeline` command is LinuxGuard itself, not a scenario-generation script.
This live-demo DB has no scenario labels; use the saved 420-run workspaces to
discuss ML and measured evaluation, rather than trying to evaluate this DB.

After both downloads, stop the VM HTTP server with Ctrl+C. Remove only the demo
binary and its unique now-empty folder in the same VM Bash session:

```bash
rm -- "$demo_bin_dir/demo-process"
rmdir -- "$demo_bin_dir"
```

The no-SSH procedure is based on the implemented CLI and audit rules. It has not
been executed on the laptop. At documentation time the PC's previous VM address
was unreachable, so it was not used to claim a fresh end-to-end verification.

Audit export option reference: [upstream ausearch manual](https://github.com/linux-audit/audit-userspace/blob/master/docs/ausearch.8).
