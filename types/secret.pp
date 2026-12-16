# @summary A secret given either in clear or wrapped in Sensitive.
type Wazuh::Secret = Variant[String[1], Sensitive[String[1]]]
