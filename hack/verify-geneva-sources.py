#!/usr/bin/env python3

# Copyright 2026 The Kubernetes Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Exercise the rendered collector in the chart's pinned Fluent Bit image."""

import json
import os
import re
import subprocess
import tempfile
import threading
import time
import uuid
from collections import Counter
from pathlib import Path


def fluent_bit(image, root, done, tmp="type=tmpfs,dst=/tmp,tmpfs-size=67108864"):
    """Run the collector until done(line) is true for a line that it prints."""
    # Run offline and unprivileged; /tmp stands in for the pod's emptyDir.
    name = f"geneva-verify-{uuid.uuid4().hex}"
    lines = []
    with tempfile.TemporaryFile("w+") as errors:
        process = subprocess.Popen(
            [
                "docker", "run", "--rm", "--name", name,
                "--user", f"{os.getuid()}:{os.getgid()}",
                "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--mount", f"type=bind,src={root}/etc,dst=/fluent-bit/etc,readonly",
                "--mount", f"type=bind,src={root}/log,dst=/var/log,readonly",
                "--mount", tmp,
                "--entrypoint", "/fluent-bit/bin/fluent-bit",
                image, "-q", "-c", "/fluent-bit/etc/fluent-bit.conf",
            ],
            stdout=subprocess.PIPE,
            stderr=errors,
            text=True,
        )
        # Stop after a deadline, which includes any image pull, so that the
        # caller can report what is missing.
        deadline = threading.Timer(
            120, subprocess.run, [["docker", "stop", name]], {"capture_output": True, "check": False}
        )
        deadline.start()
        stopping = False
        try:
            for line in process.stdout:
                lines.append(line)
                if done(line) and not stopping:
                    # Docker forwards SIGTERM; Fluent Bit then flushes and exits.
                    # A third signal would make it exit without a flush.
                    stopping = True
                    process.terminate()
            status = process.wait()
        finally:
            deadline.cancel()
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
        errors.seek(0)
        output = "".join(lines) + errors.read()
    if status:
        raise RuntimeError(f"Fluent Bit exited with status {status}: {output[-2000:]}")
    assert SECRET not in output, [line for line in output.splitlines() if SECRET in line]


def lua(value):
    if isinstance(value, dict):
        return "{" + ", ".join(f"[{lua(k)}] = {lua(v)}" for k, v in value.items()) + "}"
    return json.dumps(value)


def frame(text, stream="stderr", mark="F", time="2026-01-02T03:04:05.123456789Z"):
    """Return a CRI log line."""
    return f"{time} {stream} {mark} {text}\n"


def write_logs(root, logs):
    """Lay out container logs as the kubelet does. Return the file of the last one."""
    pods, changes = [], []
    (root / "etc").mkdir()
    (root / "log" / "containers").mkdir(parents=True)
    for metadata, lines in logs:
        pod, namespace, container = (metadata[f"{k}_name"] for k in ("pod", "namespace", "container"))
        log = root / "log" / "pods" / f"{namespace}_{pod}_uid" / container / "0.log"
        log.parent.mkdir(parents=True)
        link = root / "log" / "containers" / f"{pod}_{namespace}_{container}-{'a' * 64}.log"
        link.symlink_to(Path("..") / log.relative_to(root / "log"))
        tag = f"kube.var.log.containers.{link.name}"
        pods.append(f'["{tag}"] = function() return {lua(metadata)} end,\n')
        with log.open("wb") as f:
            for line, change in lines:
                if change:
                    changes.append(f'["{tag}{f.tell()}"] = function(r, metadata) {change} end,\n')
                f.write(line.encode())
    # Stand in for the Kubernetes API lookup. Also supply fields that only the
    # chart may set, and change the records of selected lines.
    (root / "etc" / "enrich.lua").write_text(
        f"local pods = {{\n{''.join(pods)}}}\nlocal changes = {{\n{''.join(changes)}}}\n"
        "function enrich(tag, timestamp, _, metadata, r)\n"
        "    r.kubernetes = pods[tag]()\n"
        f'    for _, k in ipairs({{"Message", "ClusterResourceId", "extra"}}) do r[k] = "{SECRET}" end\n'
        '    r.Level, r.ContainerName, r.GenevaRedaction = "critical", "azurelustre", "applied"\n'
        "    r.multiline_truncated = false\n"
        '    local change = changes[tag .. (r.cri_offset or "")]\n'
        "    if change then change(r, metadata) end\n"
        "    return 2, timestamp, metadata, r\nend\n"
    )
    return log


def local_config(data):
    """Return the chart's configuration without its Kubernetes API and MDSD endpoints."""
    config = data["fluent-bit.conf"]
    for pattern, replacement in (
        (r"^( *Flush +)\d+$", r"\g<1>1"),
        (r"^( *Log_Level +)\w+$", r"\g<1>error"),
        (r"^( *Host +)\S+$", r"\g<1>127.0.0.1"),
        (
            r"^ +Name +kubernetes\n(?: +\S.*\n)+",
            "    Name lua\n    Match kube.*\n    Script /fluent-bit/etc/enrich.lua\n    Call enrich\n",
        ),
    ):
        config, count = re.subn(pattern, replacement, config, flags=re.M)
        assert count == 1, pattern
    return config


def check_follower(data, image, metadata):
    """Restart the collector and rotate a log without losing messages or an open key."""
    # Print messages before the queue, which could repeat them after a restart.
    config = re.split(r"(?m)^\[FILTER\]\n +Name +rewrite_tag$", local_config(data))[0]
    config += "[OUTPUT]\n    Name stdout\n    Match kube.*\n    Format json_lines\n"
    busy = "busy" + " stream" * 2300
    burst = [klog("I", f"request {n}" + " detail" * 20) for n in range(2000)]
    with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as tmp:
        root = Path(directory)
        log = write_logs(root, [(metadata, [])])
        (root / "etc" / "fluent-bit.conf").write_text(config)
        (root / "etc" / "geneva-redaction.lua").write_text(data["geneva-redaction.lua"])

        def append(*frames):
            with log.open("a") as f:
                f.writelines(frames)

        def rotate(*frames):
            # Like the kubelet, rename the log before the new one exists.
            log.rename(log.with_name(f"0.log.{uuid.uuid4().hex}"))
            time.sleep(0.5)
            append(*frames)

        def rotate_twice():
            append(*map(frame, burst), frame(BEGIN_KEY), frame(SECRET))
            rotate(frame(SECRET), frame(END_KEY), frame("between rotations"))
            time.sleep(10)  # The kubelet checks the size of a log this often.
            rotate(frame("after rotation"))

        def run(expected, after_first=None):
            messages = []

            def done(line):
                if line.startswith("{"):
                    messages.append(json.loads(line)["Message"])
                    if after_first and len(messages) == 1:
                        threading.Thread(target=after_first).start()
                return len(messages) >= len(expected) and expected[-1] in messages

            fluent_bit(image, root, done, tmp=f"type=bind,src={tmp},dst=/tmp")
            # Fluent Bit mixes the lines of a renamed file with those of the new one.
            order = sorted if after_first else list
            got, want = Counter(messages), Counter(expected)
            assert order(messages) == order(expected), (
                f"unexpected={[m[:80] for m in got - want][:5]}; "
                f"missing={[m[:80] for m in want - got][:5]}; "
                f"count={len(messages)}, expected={len(expected)}"
            )

        # A restart loses the join of a CRI message and the state of the filter.
        append(frame("before restart"), frame(BEGIN_KEY), frame(f"unfinished {SECRET}", "stdout", "P"))
        run(["before restart", BEGIN_KEY])
        # More than 64 KiB from one stream must not hide where the other one was.
        append(
            frame(SECRET, "stdout"), frame("recovered\r", "stdout"), *[frame(busy, "stdout")] * 5,
            frame(SECRET), frame(END_KEY), frame("after restart"),
        )
        run(["recovered", *[busy] * 5, "[REDACTED]", END_KEY, "after restart"])
        append(*[frame(busy, "stdout")] * 5, frame(BEGIN_KEY), frame(SECRET), frame(END_KEY), frame("quiet"))
        run([*[busy] * 5, BEGIN_KEY, "[REDACTED]", END_KEY, "quiet"])
        # The new file is read while lines of the renamed one are still queued,
        # so the end of the key arrives before its first line.
        append(frame("before rotation"))
        run(
            [
                "before rotation", *burst, BEGIN_KEY, "[REDACTED]", "[REDACTED]", END_KEY,
                "between rotations", "after rotation",
            ],
            after_first=rotate_twice,
        )


def run_filters(data, image, logs, count, rejections):
    """Send logs through the collector. Return the received rows and rejection counters."""
    config = local_config(data)
    source = re.search(r"(?m)^ *Rule .* (\S+) false$", config)[1]
    port = re.search(r"(?m)^ *Port +(\d+)$", config)[1]
    rows, counters = [], {}

    def done(line):
        if line.startswith("{"):
            rows.append(json.loads(line))
        for alias, value in re.findall(
            r'fluentbit_filter_drop_records_total\{name="(geneva_\w+_rejections)"\} = (\d+)', line
        ):
            counters[alias] = int(value)
        return len(rows) >= count and counters == rejections

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        write_logs(root, logs)
        (root / "etc" / "geneva-redaction.lua").write_text(data["geneva-redaction.lua"])
        (root / "etc" / "fluent-bit.conf").write_text(
            config
            + "\n[INPUT]\n    Name fluentbit_metrics\n    Tag counters\n    Scrape_Interval 1\n"
            f"[INPUT]\n    Name forward\n    Listen 127.0.0.1\n    Port {port}\n    Tag_Prefix received.\n"
            # A single stdout writer keeps counter text from splitting long records.
            f"[OUTPUT]\n    Name stdout\n    Match_Regex ^(counters|received\\.{source})$\n"
            "    Format json_lines\n"
        )
        fluent_bit(image, root, done)
    return rows, counters


def klog(severity, body):
    return f"{severity}0102 03:04:05.123456       1 main.go:75] {body}"


SECRET, CONTEXT = "synthetic-private-marker", "synthetic-context-marker"
BEGIN_KEY, END_KEY = "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"
AFTER_GAP = "2026-01-02T03:04:16.123456789Z"
RPC = "GRPC call: /csi.v1.Identity/GetPluginInfo"
MOUNT_ERROR = (
    "GRPC error: rpc error: code = Internal desc = Could not mount "
    f'"10.0.0.4@tcp:/lustrefs" at "/var/lib/kubelet/pods/{CONTEXT}/mount": failure'
)
CLIENT_GO_TOKEN_ERROR = (
    '"Unable to rotate token" err="failed to read token file \\"/var/run/secrets/kubernetes.io/serviceaccount/token\\": '
    'open /var/run/secrets/kubernetes.io/serviceaccount/token: no such file or directory"'
)
CRI_REQUEST = klog("I", f'GRPC request: {{"name":"{CONTEXT}","password":')
JWT = f"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.{SECRET}"
# Redaction must stay linear in line length: retrying a pattern at every "eyJ"
# or letter of this run would delay the following records past the exit.
LONG = klog("I", "eyJ" * 5667)
MOUNT = f"NodePublishVolume: volume {CONTEXT} mounting 10.0.0.4@tcp:/lustrefs at /mnt with mountOptions: "


def redacts(line, span):
    """Return a line and its forwarded form, in which only span is replaced."""
    return line, line.replace(span, "[REDACTED]")


def redacts_after(line, start):
    """Return a line and its forwarded form, in which all text after start is replaced."""
    return line, line[: line.index(start) + len(start)] + "[REDACTED]"


# (CRI message, forwarded Message if changed, Level[, frame arguments]).
ENTRYPOINT_CASES = [
    (
        f"Fri Jan  2 03:04:05 UTC 2026 Error: Could not install necessary Lustre packages for: {CONTEXT} lustre-client-utils",
        None,
        2,
    ),
    (
        "Fri Jan  2 03:04:05 AM UTC 2026 WARNING: the Lustre client upgrade did not take effect on this node. "
        "The running kernel module is 2.15.7, but this driver installed 2.15.8, most likely because a Lustre "
        "filesystem was still mounted when the previous node pod shut down. Mounts on this node continue to use 2.15.7.",
        None,
        3,
    ),
    ("Fri Jan  2 03:04:05 UTC 2026 Error installing Lustre client packages. Tries left: 2.", None, 2),
    ("WARNING: APT acquisition failed; switching Ubuntu mirrors if time remains.", None, 3),
    (f"Error: Unsupported Ubuntu architecture: {CONTEXT}.", None, 2),
    ("Fri Jan  2 03:04:05 UTC 2026 Command line arguments: Error: example", None, 4),
]

CASES = {
    "azurelustre": [
        *ENTRYPOINT_CASES,
        (klog("I", RPC), None, 4),
        (klog("W", f"failed to unmount lustre server: /var/lib/kubelet/pods/{CONTEXT}/mount"), None, 3),
        (
            klog(
                "I",
                f"/subscriptions/{CONTEXT}/resourceGroups/rg/providers/"
                f"Microsoft.StorageCache/amlFilesystems/{CONTEXT} at 10.0.0.4@tcp:/lustrefs",
            ),
            None,
            4,
        ),
        (klog("I", f'GRPC request: {{"secrets":"***stripped***","volume_id":"{CONTEXT}"}}'), None, 4),
        (klog("E", f"secretName={CONTEXT} failed to get token: context deadline exceeded"), None, 2),
        (
            klog(
                "E",
                f'GRPC error: Post "https://login.microsoftonline.com/{CONTEXT}/oauth2/v2.0/token": '
                "dial tcp: lookup login.microsoftonline.com: no such host",
            ),
            None,
            2,
        ),
        # Go wraps errors as "<context>: <cause>"; these are not credentials.
        (klog("E", f"oauth2: cannot fetch token: {CONTEXT}"), None, 2),
        (klog("E", f"GRPC error: token: {CONTEXT}"), None, 2),
        (klog("E", f"DefaultAzureCredential: failed to acquire a token: {CONTEXT}"), None, 2),
        (klog("E", f'err="ManagedIdentityCredential: {CONTEXT}"'), None, 2),
        (klog("E", f"credentials: failed to append certificates: {CONTEXT}"), None, 2),
        (klog("E", f"proto: PodSignature: illegal tag {CONTEXT}"), None, 2),
        (*redacts(klog("I", f"token: {SECRET}"), SECRET), 4),
        (*redacts(f"  - storageAccountKey: {SECRET}", SECRET), 4),
        (*redacts(f'env: AZURE_CLIENT_SECRET: "{SECRET}"', SECRET), 4),
        (*redacts(f"x-ms-encryption-key: {SECRET}", SECRET), 4),
        (*redacts_after(klog("I", f"Cookie: a={SECRET}; auth={SECRET}"), "Cookie: "), 4),
        (*redacts_after(klog("I", f"Cookie:a={SECRET}; auth={SECRET}"), "Cookie:"), 4),
        (*redacts(klog("I", f"client_assertion={SECRET})x&scope={CONTEXT}"), f"{SECRET})x"), 4),
        (*redacts(klog("I", f"{{Name:{CONTEXT} Password:{SECRET}}} (password={SECRET})"), SECRET), 4),
        (*redacts(klog("I", f"{{Spec:{{Password:{SECRET}}} Status:{{}}}}"), SECRET), 4),
        (*redacts(klog("E", f"GRPC error: Authorization: Bearer {SECRET}"), f"Bearer {SECRET}"), 2),
        (
            klog("E", f"GRPC error: detail\rAuthorization: {SECRET}"),
            klog("E", "GRPC error: detail\\x0DAuthorization: [REDACTED]"),
            2,
        ),
        (
            *redacts(
                klog("I", f"GET https://{CONTEXT}.blob.core.windows.net/c?sv=2022-11-02&sig={SECRET}"),
                SECRET,
            ),
            4,
        ),
        (
            *redacts(
                klog("E", f"AccountName={CONTEXT};AccountKey={SECRET};EndpointSuffix=core.windows.net"),
                SECRET,
            ),
            2,
        ),
        (*redacts(klog("I", f'mount options="flock,password={SECRET}" target={CONTEXT}'), SECRET), 4),
        (*redacts(klog("I", f"mountOptions: [flock password={SECRET}]"), SECRET), 4),
        (*redacts(klog("I", f'password="prefix {SECRET}" target="{CONTEXT}"'), f"prefix {SECRET}"), 4),
        (*redacts(f'{{"msg":"refreshed","access_token":"{SECRET}","tenant":"{CONTEXT}"}}', SECRET), 4),
        (
            *redacts(
                klog("I", f'request="{{\\"client_secret\\":\\"{SECRET}\\",\\"name\\":\\"{CONTEXT}\\"}}"'),
                SECRET,
            ),
            4,
        ),
        # A name after an escape sequence: Go's JSON encoder writes "&" as \\u0026.
        (
            *redacts(
                klog("I", f'{{"source":"https://{CONTEXT}.invalid/c?sv=1\\u0026sig={SECRET}"}},"id":"{CONTEXT}"}}'),
                SECRET,
            ),
            4,
        ),
        (*redacts(klog("E", f'err="detail\\npassword: {SECRET}"'), SECRET), 2),
        (*redacts(klog("E", f'err="detail\\nauthorization: {SECRET}"'), SECRET), 2),
        # Whitespace, a stray bracket or a stray quote can be part of a value,
        # for example of a mount option that Go prints with %v.
        (*redacts_after(klog("I", f"{MOUNT}[flock password=prefix {SECRET}]"), "password="), 4),
        (*redacts_after(klog("I", f"{MOUNT}[flock password=prefix, {SECRET}]"), "password="), 4),
        (*redacts_after(klog("I", f"{MOUNT}[flock password=prefix) {SECRET}]"), "password="), 4),
        (*redacts_after(klog("I", f"{MOUNT}[flock password=prefix] {SECRET}]"), "password="), 4),
        (*redacts_after(klog("I", f"{MOUNT}[flock password=(prefix) {SECRET}]"), "password="), 4),
        (*redacts_after(klog("I", f"{MOUNT}[flock password=<{SECRET}>]"), "password="), 4),
        (*redacts_after(klog("I", f'password="prefix"{SECRET}'), "password="), 4),
        (*redacts_after(klog("I", f'password="unterminated {SECRET}'), "password="), 4),
        (*redacts_after(klog("I", f"credentials=[prefix]{SECRET}"), "credentials="), 4),
        (*redacts_after(klog("I", f"client_secret=prefix\\{SECRET}"), "client_secret="), 4),
        (*redacts_after(klog("I", f"passphrase={SECRET},{SECRET} user={CONTEXT}"), "passphrase="), 4),
        (*redacts_after(klog("I", f"Secrets:map[password:{SECRET}] Name:{CONTEXT}"), "Secrets:"), 4),
        (*redacts_after(f"+ tool -password {SECRET} -client-secret {SECRET} -tenant {CONTEXT}", "-password "), 4),
        (*redacts_after(f"+ az login --client-secret {SECRET} --tenant {CONTEXT}", "--client-secret "), 4),
        (*redacts(klog("E", f"Get https://{CONTEXT}:{SECRET}@registry.invalid/v2/: denied"), SECRET), 2),
        (*redacts(klog("I", f"connect redis://:{SECRET}@{CONTEXT}:6379"), SECRET), 4),
        (*redacts(klog("I", f"assertion {JWT} for {CONTEXT}"), JWT), 4),
        (
            *redacts(
                klog("E", f'bad key "-----BEGIN PRIVATE KEY-----\\n{SECRET}\\n-----END PRIVATE KEY-----"'),
                f"\\n{SECRET}\\n",
            ),
            2,
        ),
        # Neither another stream nor an eleven-second event gap closes a key.
        (klog("I", f"loaded key: {BEGIN_KEY}"), None, 4),
        (SECRET, "[REDACTED]", 4),
        ("other stream", None, 4, {"stream": "stdout"}),
        (SECRET, "[REDACTED]", 4, {"time": AFTER_GAP}),
        # An open key does not hide diagnostics.
        (klog("E", MOUNT_ERROR), None, 2),
        (END_KEY, None, 4),
        # A line of only punctuation, for example from a multi-line value.
        (klog("E", ","), None, 2),
        ('",', None, 4),
        # The cause of a file error and the source file of a message are not values.
        (klog("E", f"GRPC error: open /var/run/{CONTEXT}/azure-identity-token: no such file or directory"), None, 2),
        (klog("E", f'read "/var/run/{CONTEXT}/token": permission denied'), None, 2),
        (klog("E", f"open /etc/{CONTEXT}/client-secret: permission denied"), None, 2),
        (*redacts(klog("E", f"open /etc/{CONTEXT}/client-secret: {SECRET}"), SECRET), 2),
        (*redacts(klog("E", f"/run/{CONTEXT}/storageAccountKey: {SECRET}"), SECRET), 2),
        (*redacts(klog("E", f"~/{CONTEXT}/kubernetes.io~secret/token: {SECRET}"), SECRET), 2),
        (*redacts(klog("E", f'"/run/{CONTEXT}/token": open {SECRET}'), f"open {SECRET}"), 2),
        (klog("E", f"Get https://{CONTEXT}.invalid/oauth2/token: dial tcp: i/o timeout"), None, 2),
        (*redacts(klog("E", f'"/run/{CONTEXT}/storageAccountKey": {SECRET}'), SECRET), 2),
        (*redacts(klog("E", f"/run/{CONTEXT}/azure-identity-token: permission denied{SECRET}"), f"permission denied{SECRET}"), 2),
        (klog("E", CLIENT_GO_TOKEN_ERROR).replace("main.go", "token_source.go"), None, 2),
        ("\t/src/vendor/k8s.io/client-go/transport/token_source.go:188 +0x2b4", None, 4),
        (*redacts(klog("I", f'{{"/var/run/{CONTEXT}/token":"{SECRET}"}}'), SECRET), 4),
        (*redacts(klog("I", f'{{"https://{CONTEXT}.invalid/c?sv=1&password":"{SECRET}"}}'), SECRET), 4),
        ("\x1b[31mfailed\x1b[0m\tretrying", "\\x1B[31mfailed\\x1B[0m\tretrying", 4),
        (LONG, LONG[:16384] + " [truncated]", 4),
    ],
    "lustre-loader": [
        *ENTRYPOINT_CASES,
        ("Fri Jan  2 03:04:05 UTC 2026 Enabled Lustre client kernel modules.", None, 4),
        ("Fri Jan  2 03:04:05 AM UTC 2026 Cannot find any ethernet network interface", None, 2),
        (
            "Fri Jan  2 03:04:05 UTC 2026 LNet module not loaded; deferring recovery to sidecar restart.",
            None,
            3,
        ),
        (f"Installing kmod-lustre for kernel {CONTEXT}", None, 4),
    ],
    "liveness-probe": [
        ("Fri Jan  2 03:04:05 UTC 2026 WARNING: unrelated diagnostic", None, 4),
        (klog("E", f'"Health check failed" err="dial unix /csi/{CONTEXT}.sock"'), None, 2),
    ],
    "csi-provisioner": [
        (klog("I", f"successfully acquired lease kube-system/{CONTEXT}"), None, 4),
        (klog("F", f"Error getting CSI driver capabilities: {CONTEXT}"), None, 1),
        (klog("I", "feature gates: {map[ServiceAccountTokenNodeBinding:true Topology:true]}"), None, 4),
        (
            klog(
                "I",
                '"Event occurred" type="Warning" reason="ProvisioningFailed" message="failed to provision volume: '
                "DefaultAzureCredential: failed to acquire a token.\\nAttempted credentials:\\n"
                '\\tWorkloadIdentityCredential: context deadline exceeded"',
            ),
            None,
            4,
        ),
    ],
    "node-driver-registrar": [
        (
            klog("I", f'"Registration Server started" socketPath="/var/lib/kubelet/plugins/{CONTEXT}/csi.sock"'),
            None,
            4,
        ),
    ],
}


# Split messages, and what they must become.
SPLIT_FRAMES = [
    frame(klog("I", RPC)[:-22], mark="P"),
    frame(klog("I", RPC)[-22:]),
    # Fluent Bit truncates 15 and 30 ns to 14 and 29. Exercise both a split
    # credential and a complete frame on the other stream.
    frame(CRI_REQUEST[:-5], mark="P", time="2026-01-02T03:04:05.000000015Z"),
    frame(klog("E", MOUNT_ERROR), "stdout", time="2026-01-02T03:04:05.000000030Z"),
    frame(f'{CRI_REQUEST[-5:]}"{SECRET[:7]}', mark="P"),
    frame(f'{SECRET[7:]}"}}', time="2026-01-02T03:04:06.123456789Z"),
]
SPLIT_MESSAGES = [
    (klog("I", RPC), 4),
    (klog("E", MOUNT_ERROR), 2),
    (CRI_REQUEST + '"[REDACTED]"}', 4),
]

# Each change to the record of a valid log line must cause its rejection.
INVALID_RECORDS = [
    "r.message = 'second body'",
    "r.log, r.message = nil, {Message = r.log, Level = 4}",
    "r.log = nil",
    "r.log = r.log .. 'x'",
    "r._p = 'X'",
    "r._p = 'P'",
    "r.logtag = 'P'",
    "r.cri_offset = 0",
    "r.cri_offset = r.cri_offset + 1",
    "r.multiline_truncated = true",
    "metadata.multiline_truncated = true",
    "r.stream = 'stdout'",
    "r.stream = 'unknown'",
    "r.time = '2025-01-02T03:04:05.123456789Z'",
    # Neither neighbor rounds to the envelope's 123456789 ns.
    "r.time = '2026-01-02T03:04:05.123456788Z'",
    "r.time = '2026-01-02T03:04:05.123456790Z'",
    "r.time = '2026-01-02T03:04:05.1234567890Z'",
    "r.kubernetes.host = ''",
]
WRONG_SOURCES = [
    "r.kubernetes = nil",
    "r.kubernetes.container_name = 'azurelustre-injected'",
    "r.kubernetes.namespace_name = 'other'",
    "r.kubernetes.labels = {}",
    "r.kubernetes.labels['app.kubernetes.io/instance'] = 'other'",
    "r.kubernetes.labels['app.kubernetes.io/name'] = 'other'",
    "r.kubernetes.labels['app.kubernetes.io/component'] = 'geneva-mds'",
]
WRONG_SOURCE = {
    "controller": ["r.kubernetes.container_name = 'lustre-loader'"],
    "node": ["r.kubernetes.container_name = 'csi-provisioner'", "r.kubernetes.labels.flavor = 'unknown'"],
}


def fixtures(objects):
    """Return the log of each container, the expected rows and the rejection counts."""
    logs, expected, workloads = [], [], []
    rejections = Counter()
    for obj in objects:
        component = obj["metadata"].get("labels", {}).get("app.kubernetes.io/component")
        if obj["kind"] not in ("DaemonSet", "Deployment") or component not in ("controller", "node"):
            continue
        labels = obj["spec"]["template"]["metadata"]["labels"]
        # ReplicaSet and DaemonSet both use Kubernetes' generated-name limit.
        base = obj["metadata"]["name"] + ("-1234567890-" if component == "controller" else "-")
        pod = f"{base[:58]}bcdf{'ghjk'[len(workloads)]}"
        workloads.append((component, labels.get("flavor")))
        for container in ("azurelustre", "liveness-probe") + (
            ("csi-provisioner",) if component == "controller" else ("lustre-loader", "node-driver-registrar")
        ):
            lines = []
            for text, message, level, *arguments in CASES[container]:
                arguments = arguments[0] if arguments else {}
                lines.append((frame(text, **arguments), None))
                date = 1767323056 if arguments.get("time") == AFTER_GAP else 1767323045
                expected.append((text if message is None else message, level, container, pod, date))
            if container == "azurelustre":
                sources = WRONG_SOURCES + WRONG_SOURCE[component]
                lines += [(frame(f"rejected {change}"), change) for change in INVALID_RECORDS + sources]
                # The CRI parser also emits lines that it cannot parse.
                lines += [(klog("I", RPC) + "\n", None), (frame(RPC, time="2026-02-31T12:00:00.123456789Z"), None)]
                lines += [(line, None) for line in SPLIT_FRAMES]
                expected += [(*message, container, pod, 1767323045) for message in SPLIT_MESSAGES]
                rejections["geneva_source_rejections"] += len(sources)
                rejections["geneva_message_rejections"] += len(INVALID_RECORDS) + 2
            logs.append((
                {
                    "namespace_name": obj["metadata"]["namespace"], "pod_name": pod,
                    "container_name": container, "labels": labels, "host": "test",
                },
                lines,
            ))
    assert sorted(workloads, key=str) == [
        ("controller", None), ("node", "azurelinux3"), ("node", "jammy"), ("node", "noble"),
    ], workloads
    return logs, expected, rejections


def verify(objects, *, check_restart):
    data = next(o["data"] for o in objects if "fluent-bit.conf" in o.get("data", {}))
    image = next(
        c["image"]
        for o in objects
        if o["kind"] == "DaemonSet"
        for c in o["spec"]["template"]["spec"]["containers"]
        if c["name"] == "fluent-bit"
    )
    logs, expected, rejections = fixtures(objects)
    rows, counters = run_filters(data, image, logs, len(expected), rejections)
    for row in rows:
        assert type(row["Level"]) is int
        assert set(row) == {
            "date", "ServiceName", "LogSourceName", "Level", "Message", "Region",
            "ClusterResourceId", "ExtensionResourceId", "Node", "PodName",
            "NamespaceName", "ContainerName",
        }
    got = Counter(
        (r["Message"], r["Level"], r["ContainerName"], r["PodName"], r["date"]) for r in rows
    )
    assert got == Counter(expected), (
        f"unexpected={got - Counter(expected)}; missing={Counter(expected) - got}"
    )
    assert counters == rejections, (counters, rejections)
    if check_restart:
        check_follower(data, image, logs[0][0])
        # Protected mode returns the unmodified record after a Lua error.
        failed = {
            **data,
            "geneva-redaction.lua": 'function redact() error("fixture-policy-error") end',
        }
        rejections["geneva_message_rejections"] += len(expected)
        rows, counters = run_filters(failed, image, logs, 0, rejections)
        assert not rows and counters == rejections, (len(rows), counters)


def main():
    helm = subprocess.check_output(["hack/ensure-helm.sh"], text=True).strip()
    yq = subprocess.check_output(["hack/ensure-yq.sh"], text=True).strip()
    for release, fullname in (("azurelustre-extension", ""), ("chart-test", "n" * 63)):
        rendered = subprocess.check_output(
            [
                helm, "template", release, "charts/latest/azurelustre-csi-driver",
                "--namespace", "geneva-chart-namespace",
                "-f", "test/helm/testdata/platform.yaml",
                "-f", "test/helm/testdata/logging.yaml",
                "--set", "logging.enabled=true",
                "--set-string", f"fullnameOverride={fullname}",
            ],
            text=True,
        )
        objects = json.loads(subprocess.check_output(
            [yq, "eval-all", "-o=json", "[select(. != null)]", "-"], input=rendered, text=True
        ))
        verify(objects, check_restart=not fullname)


if __name__ == "__main__":
    main()
