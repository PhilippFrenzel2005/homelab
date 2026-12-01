# Detection Rules Moved to `PhilippFrenzel2005/soc-detections`

Detection-as-Code rules (Sigma YAML, positive/benign-twin fixtures, behavioral Suricata NIDS signatures, Cilium Tetragon eBPF policies, and YARA rules) now live in the dedicated repository:

- **GitHub:** `https://github.com/PhilippFrenzel2005/soc-detections`
- **Local checkout (`daybreak`):** `/root/soc-detections`
- **Auto-Deploy:** Pushes to `main` on `soc-detections` automatically run fixture tests, compile Elastic EQL, validate against Elasticsearch `/_eql/search`, and deploy live into Kibana Detection Engine via `daybreak-soc-detections`.
