# @summary One `<office365>` block of wazuh::agent::office365. In Wazuh 5.0 the
#   Office 365 module runs on an agent, not on the manager.
type Wazuh::Office365 = Struct[{
  tenants                      => Hash[String[1], Struct[{
    client_id     => String[1],
    tenant_id     => String[1],
    client_secret => Variant[String[1], Sensitive[String[1]]],
  }], 1],
  Optional[subscriptions]      => Array[String[1], 1],
  Optional[enabled]            => Wazuh::Yesno,
  Optional[interval]           => Wazuh::Interval,
  Optional[only_future_events] => Wazuh::Yesno,
}]
