# @summary One `<ms-graph>` block of wazuh::agent::ms_graph. In Wazuh 5.0 the
#   Microsoft Graph module runs on an agent, not on the manager.
type Wazuh::MS_Graph = Struct[{
  tenants                      => Hash[String[1], Struct[{
    client_id    => String[1],
    tenant_id    => String[1],
    secret_value => Variant[String[1], Sensitive[String[1]]],
  }], 1],
  Optional[resources]          => Hash[String[1], Array[String[1], 1], 1],
  Optional[enabled]            => Wazuh::Yesno,
  Optional[interval]           => Wazuh::Interval,
  Optional[only_future_events] => Wazuh::Yesno,
}]
