/*
Copyright 2026 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package genevaruntime

import (
	"cmp"
	"slices"
	"strings"
)

const (
	// secret must never leave the collector, while public must stay readable.
	secret = "synthetic-private-marker"
	public = "synthetic-context-marker"

	beginKey  = "-----BEGIN RSA PRIVATE KEY-----" // #nosec G101 -- not a key
	endKey    = "-----END RSA PRIVATE KEY-----"
	eventTime = "2026-01-02T03:04:05.123456789Z"
	afterGap  = "2026-01-02T03:04:16.123456789Z"

	rpc        = "GRPC call: /csi.v1.Identity/GetPluginInfo"
	mountError = "GRPC error: rpc error: code = Internal desc = Could not mount " +
		`"10.0.0.4@tcp:/lustrefs" at "/var/lib/kubelet/pods/` + public + `/mount": failure`
	clientGoTokenError = `"Unable to rotate token" err="failed to read token file \"/var/run/secrets/kubernetes.io/serviceaccount/token\": ` +
		`open /var/run/secrets/kubernetes.io/serviceaccount/token: no such file or directory"`
	jwt   = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0." + secret
	mount = "NodePublishVolume: volume " + public + " mounting 10.0.0.4@tcp:/lustrefs at /mnt with mountOptions: "
)

var (
	// containers whose logs the collector reads, by component.
	containers = map[string][]string{
		"controller": {"azurelustre", "liveness-probe", "csi-provisioner"},
		"node":       {"azurelustre", "liveness-probe", "lustre-loader", "node-driver-registrar"},
	}

	entrypointMessages = []message{
		keeps("Fri Jan  2 03:04:05 UTC 2026 Error: Could not install necessary Lustre packages for: "+public+" lustre-client-utils", 2),
		keeps("Fri Jan  2 03:04:05 AM UTC 2026 WARNING: the Lustre client upgrade did not take effect on this node. "+
			"The running kernel module is 2.15.7, but this driver installed 2.15.8, most likely because a Lustre "+
			"filesystem was still mounted when the previous node pod shut down. Mounts on this node continue to use 2.15.7.", 3),
		keeps("Fri Jan  2 03:04:05 UTC 2026 Error installing Lustre client packages. Tries left: 2.", 2),
		keeps("WARNING: APT acquisition failed; switching Ubuntu mirrors if time remains.", 3),
		keeps("Error: Unsupported Ubuntu architecture: "+public+".", 2),
		keeps("Fri Jan  2 03:04:05 UTC 2026 Command line arguments: Error: example", 4),
	}

	// Redaction must stay linear in line length: retrying a pattern at every "eyJ"
	// or letter of this run would delay the following records past the exit.
	long = klog("I", strings.Repeat("eyJ", 5667))

	// messages that each container prints, in order.
	messages = map[string][]message{
		"azurelustre": slices.Concat(entrypointMessages, []message{
			keeps(klog("I", rpc), 4),
			keeps(klog("W", "failed to unmount lustre server: /var/lib/kubelet/pods/"+public+"/mount"), 3),
			keeps(klog("I", "/subscriptions/"+public+"/resourceGroups/rg/providers/"+
				"Microsoft.StorageCache/amlFilesystems/"+public+" at 10.0.0.4@tcp:/lustrefs"), 4),
			keeps(klog("I", `GRPC request: {"secrets":"***stripped***","volume_id":"`+public+`"}`), 4),
			keeps(klog("E", "secretName="+public+" failed to get token: context deadline exceeded"), 2),
			keeps(klog("E", `GRPC error: Post "https://login.microsoftonline.com/`+public+`/oauth2/v2.0/token": `+
				"dial tcp: lookup login.microsoftonline.com: no such host"), 2),
			// Go wraps errors as "<context>: <cause>"; these are not credentials.
			keeps(klog("E", "oauth2: cannot fetch token: "+public), 2),
			keeps(klog("E", "GRPC error: token: "+public), 2),
			keeps(klog("E", "DefaultAzureCredential: failed to acquire a token: "+public), 2),
			keeps(klog("E", `err="ManagedIdentityCredential: `+public+`"`), 2),
			keeps(klog("E", "credentials: failed to append certificates: "+public), 2),
			keeps(klog("E", "proto: PodSignature: illegal tag "+public), 2),
			redacts(klog("I", "token: "+secret), secret, 4),
			redacts("  - storageAccountKey: "+secret, secret, 4),
			redacts(`env: AZURE_CLIENT_SECRET: "`+secret+`"`, secret, 4),
			redacts("x-ms-encryption-key: "+secret, secret, 4),
			redactsAfter(klog("I", "Cookie: a="+secret+"; auth="+secret), "Cookie: "),
			redactsAfter(klog("I", "Cookie:a="+secret+"; auth="+secret), "Cookie:"),
			redacts(klog("I", "client_assertion="+secret+")x&scope="+public), secret+")x", 4),
			redacts(klog("I", "{Name:"+public+" Password:"+secret+"} (password="+secret+")"), secret, 4),
			redacts(klog("I", "{Spec:{Password:"+secret+"} Status:{}}"), secret, 4),
			redacts(klog("E", "GRPC error: Authorization: Bearer "+secret), "Bearer "+secret, 2),
			{
				text:  klog("E", "GRPC error: detail\rAuthorization: "+secret),
				want:  klog("E", `GRPC error: detail\x0DAuthorization: [REDACTED]`),
				level: 2,
			},
			redacts(klog("I", "GET https://"+public+".blob.core.windows.net/c?sv=2022-11-02&sig="+secret), secret, 4),
			redacts(klog("E", "AccountName="+public+";AccountKey="+secret+";EndpointSuffix=core.windows.net"), secret, 2),
			redacts(klog("I", `mount options="flock,password=`+secret+`" target=`+public), secret, 4),
			redacts(klog("I", "mountOptions: [flock password="+secret+"]"), secret, 4),
			redacts(klog("I", `password="prefix `+secret+`"`), "prefix "+secret, 4),
			redacts(`{"msg":"refreshed","access_token":"`+secret+`","tenant":"`+public+`"}`, secret, 4),
			redacts(klog("I", `request="{\"client_secret\":\"`+secret+`\",\"name\":\"`+public+`\"}"`), secret, 4),
			// A name after an escape sequence: Go's JSON encoder writes "&" as \u0026.
			redacts(klog("I", `{"source":"https://`+public+`.invalid/c?sv=1\u0026sig=`+secret+`"},"id":"`+public+`"}`), secret, 4),
			redacts(klog("E", `err="detail\npassword: `+secret+`"`), secret, 2),
			redacts(klog("E", `err="detail\nauthorization: `+secret+`"`), secret, 2),
			// Whitespace, a stray bracket or a stray quote can be part of a value,
			// for example of a mount option that Go prints with %v.
			redactsAfter(klog("I", mount+"[flock password=prefix "+secret+"]"), "password="),
			redactsAfter(klog("I", mount+"[flock password=prefix, "+secret+"]"), "password="),
			redactsAfter(klog("I", mount+"[flock password=prefix) "+secret+"]"), "password="),
			redactsAfter(klog("I", mount+"[flock password=prefix] "+secret+"]"), "password="),
			redactsAfter(klog("I", mount+"[flock password=(prefix) "+secret+"]"), "password="),
			redactsAfter(klog("I", mount+"[flock password=<"+secret+">]"), "password="),
			redactsAfter(klog("I", mount+"[flock password=true "+secret+"]"), "password="),
			redactsAfter(klog("I", mount+"[flock password=<nil> "+secret+"]"), "password="),
			redactsAfter(klog("I", mount+"[flock password=[] "+secret+"]"), "password="),
			redactsAfter(klog("I", mount+`[flock password="prefix" target="`+secret+`"]`), "password="),
			redactsAfter(klog("I", "Mounting arguments: -t lustre -o flock,password=true "+secret+" 10.0.0.4@tcp:/lustrefs /mnt"), "password="),
			redactsAfter(klog("I", `GRPC request: {"mount_flags":["flock","password=true `+secret+`"]}`), "password="),
			redactsAfter(klog("I", `password="prefix"`+secret), "password="),
			redactsAfter(klog("I", `password="unterminated `+secret), "password="),
			redactsAfter(klog("I", "credentials=[prefix]"+secret), "credentials="),
			redactsAfter(klog("I", `client_secret=prefix\`+secret), "client_secret="),
			redactsAfter(klog("I", "passphrase="+secret+","+secret+" user="+public), "passphrase="),
			redactsAfter(klog("I", "Secrets:map[password:"+secret+"] Name:"+public), "Secrets:"),
			redactsAfter("+ tool -password "+secret+" -client-secret "+secret+" -tenant "+public, "-password "),
			redactsAfter("+ az login --client-secret "+secret+" --tenant "+public, "--client-secret "),
			redacts(klog("E", "Get https://"+public+":"+secret+"@registry.invalid/v2/: denied"), secret, 2),
			redacts(klog("I", "connect redis://:"+secret+"@"+public+":6379"), secret, 4),
			redacts(klog("I", "assertion "+jwt+" for "+public), jwt, 4),
			redacts(klog("E", `bad key "-----BEGIN PRIVATE KEY-----\n`+secret+`\n-----END PRIVATE KEY-----"`), `\n`+secret+`\n`, 2),
			// Neither another stream nor an eleven-second event gap closes a key.
			keeps(klog("I", "loaded key: "+beginKey), 4),
			redacts(secret, secret, 4),
			{text: "other stream", want: "other stream", level: 4, stream: "stdout"},
			{text: secret, want: "[REDACTED]", level: 4, time: afterGap},
			// An open key does not hide diagnostics.
			keeps(klog("E", mountError), 2),
			keeps(endKey, 4),
			// A line of only punctuation, for example from a multi-line value.
			keeps(klog("E", ","), 2),
			keeps(`",`, 4),
			// The cause of a file error and the source file of a message are not values.
			keeps(klog("E", "GRPC error: open /var/run/"+public+"/azure-identity-token: no such file or directory"), 2),
			keeps(klog("E", `read "/var/run/`+public+`/token": permission denied`), 2),
			keeps(klog("E", "open /etc/"+public+"/client-secret: permission denied"), 2),
			redacts(klog("E", "open /etc/"+public+"/client-secret: "+secret), secret, 2),
			redacts(klog("E", "/run/"+public+"/storageAccountKey: "+secret), secret, 2),
			redacts(klog("E", "~/"+public+"/kubernetes.io~secret/token: "+secret), secret, 2),
			redacts(klog("E", `"/run/`+public+`/token": open `+secret), "open "+secret, 2),
			keeps(klog("E", "Get https://"+public+".invalid/oauth2/token: dial tcp: i/o timeout"), 2),
			redacts(klog("E", `"/run/`+public+`/storageAccountKey": `+secret), secret, 2),
			redacts(klog("E", "/run/"+public+"/azure-identity-token: permission denied"+secret), "permission denied"+secret, 2),
			keeps(strings.Replace(klog("E", clientGoTokenError), "main.go", "token_source.go", 1), 2),
			keeps("\t/src/vendor/k8s.io/client-go/transport/token_source.go:188 +0x2b4", 4),
			redacts(klog("I", `{"/var/run/`+public+`/token":"`+secret+`"}`), secret, 4),
			redacts(klog("I", `{"https://`+public+`.invalid/c?sv=1&password":"`+secret+`"}`), secret, 4),
			{text: "\x1b[31mfailed\x1b[0m\tretrying", want: `\x1B[31mfailed\x1B[0m` + "\tretrying", level: 4},
			{text: long, want: long[:16384] + " [truncated]", level: 4},
		}),
		"lustre-loader": slices.Concat(entrypointMessages, []message{
			keeps("Fri Jan  2 03:04:05 UTC 2026 Enabled Lustre client kernel modules.", 4),
			keeps("Fri Jan  2 03:04:05 AM UTC 2026 Cannot find any ethernet network interface", 2),
			keeps("Fri Jan  2 03:04:05 UTC 2026 LNet module not loaded; deferring recovery to sidecar restart.", 3),
			keeps("Installing kmod-lustre for kernel "+public, 4),
		}),
		"liveness-probe": {
			keeps("Fri Jan  2 03:04:05 UTC 2026 WARNING: unrelated diagnostic", 4),
			keeps(klog("E", `"Health check failed" err="dial unix /csi/`+public+`.sock"`), 2),
		},
		"csi-provisioner": {
			keeps(klog("I", "successfully acquired lease kube-system/"+public), 4),
			keeps(klog("F", "Error getting CSI driver capabilities: "+public), 1),
			keeps(klog("I", "feature gates: {map[ServiceAccountTokenNodeBinding:true Topology:true]}"), 4),
			keeps(klog("I", `"Event occurred" type="Warning" reason="ProvisioningFailed" message="failed to provision volume: `+
				`DefaultAzureCredential: failed to acquire a token.\nAttempted credentials:\n`+
				`\tWorkloadIdentityCredential: context deadline exceeded"`), 4),
		},
		"node-driver-registrar": {
			keeps(klog("I", `"Registration Server started" socketPath="/var/lib/kubelet/plugins/`+public+`/csi.sock"`), 4),
		},
	}

	call    = klog("I", rpc)
	request = klog("I", `GRPC request: {"name":"`+public+`","password":`)

	// splitFrames are messages that the container runtime split, and
	// splitMessages what they must become.
	splitFrames = []string{
		frame(eventTime, "stderr", "P", call[:len(call)-22]),
		frame(eventTime, "stderr", "F", call[len(call)-22:]),
		// Fluent Bit truncates 15 and 30 ns to 14 and 29. Exercise both a split
		// credential and a complete frame on the other stream.
		frame("2026-01-02T03:04:05.000000015Z", "stderr", "P", request[:len(request)-5]),
		frame("2026-01-02T03:04:05.000000030Z", "stdout", "F", klog("E", mountError)),
		frame(eventTime, "stderr", "P", request[len(request)-5:]+`"`+secret[:7]),
		frame("2026-01-02T03:04:06.123456789Z", "stderr", "F", secret[7:]+`"}`),
	}
	splitMessages = []message{
		{want: call, level: 4},
		{want: klog("E", mountError), level: 2},
		{want: request + `"[REDACTED]"}`, level: 4},
	}

	// Each change to the record of a valid log line must cause its rejection.
	invalidRecords = []string{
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
		// Neither neighbor rounds to the envelope's 123456789 ns.
		"r.time = '2026-01-02T03:04:05.123456788Z'",
		"r.time = '2026-01-02T03:04:05.123456790Z'",
		"r.time = '2026-01-02T03:04:05.1234567890Z'",
		"r.kubernetes.host = ''",
	}
	wrongSources = []string{
		"r.kubernetes = nil",
		"r.kubernetes.container_name = 'azurelustre-injected'",
		"r.kubernetes.namespace_name = 'other'",
		"r.kubernetes.labels = {}",
		"r.kubernetes.labels['app.kubernetes.io/instance'] = 'other'",
		"r.kubernetes.labels['app.kubernetes.io/name'] = 'other'",
		"r.kubernetes.labels['app.kubernetes.io/component'] = 'geneva-mds'",
	}
	wrongComponentSources = map[string][]string{
		"controller": {"r.kubernetes.container_name = 'lustre-loader'"},
		"node":       {"r.kubernetes.container_name = 'csi-provisioner'", "r.kubernetes.labels.flavor = 'unknown'"},
	}
)

// message is what a container prints, and what the collector must forward for
// it.
type message struct {
	text   string
	want   string
	level  int    // 1 critical, 2 error, 3 warning, 4 information
	stream string // stderr by default
	time   string // eventTime by default
}

func (m message) frame() string {
	return frame(cmp.Or(m.time, eventTime), cmp.Or(m.stream, "stderr"), "F", m.text)
}

// keeps expects the collector to forward text as is.
func keeps(text string, level int) message {
	return message{text: text, want: text, level: level}
}

// redacts expects the collector to replace value, and nothing else.
func redacts(text, value string, level int) message {
	return message{text: text, want: strings.ReplaceAll(text, value, "[REDACTED]"), level: level}
}

// redactsAfter expects the collector to replace all text after start in an
// informational message.
func redactsAfter(text, start string) message {
	before, _, _ := strings.Cut(text, start)
	return message{text: text, want: before + start + "[REDACTED]", level: 4}
}

// klog formats a message like k8s.io/klog.
func klog(severity, body string) string {
	return severity + "0102 03:04:05.123456       1 main.go:75] " + body
}

// frame formats a line of a CRI log. The tag is F for a full line and P for a
// partial one.
func frame(time, stream, tag, text string) string {
	return time + " " + stream + " " + tag + " " + text + "\n"
}

func stderr(text string) string {
	return frame(eventTime, "stderr", "F", text)
}

func stdout(text string) string {
	return frame(eventTime, "stdout", "F", text)
}
