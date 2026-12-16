# @summary The Wazuh 5.0 manager cluster key: exactly 32 letters or digits.
type Wazuh::Clusterkey = Pattern[/\A[A-Za-z0-9]{32}\z/]
