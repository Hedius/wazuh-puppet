# @summary A PEM certificate (or a chain of them), given as its content.
type Wazuh::Certificate = Pattern[/\A\s*-----BEGIN CERTIFICATE-----/]
