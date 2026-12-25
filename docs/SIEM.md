# Local SIEM export

Export a reviewed case as a single newline-delimited JSON event:

```bash
python -m mailevidence export CASE_ID jsonl event.jsonl
```

For example, copy/append this reviewed event into a monitored log on a self-hosted Wazuh installation. Configure a localfile collector on the system where the log is located (adapt the path and permissions):

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/mailevidence/events.jsonl</location>
</localfile>
```

This is a configuration example, not a verified installed Wazuh integration. Follow the SIEM's applicable documentation and review sensitive information before shipping logs. The JSONL event excludes the raw original message, attachment contents, and raw IOC values.
