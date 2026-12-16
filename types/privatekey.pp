# @summary An unencrypted PEM private key, given in clear or wrapped in Sensitive.
#
# PKCS#8 (`BEGIN PRIVATE KEY`) or the traditional RSA and EC forms. The indexer
# accepts PKCS#8 only (see wazuh::indexer).
type Wazuh::Privatekey = Variant[
  Pattern[/\A\s*-----BEGIN (RSA |EC )?PRIVATE KEY-----/],
  Sensitive[Pattern[/\A\s*-----BEGIN (RSA |EC )?PRIVATE KEY-----/]],
]
