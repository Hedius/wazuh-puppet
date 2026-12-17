# @summary One `<localfile>` entry of the agent configuration.
type Wazuh::Localfile = Struct[{
  log_format                     => String[1],
  Optional[location]             => Optional[String],
  Optional[exclude]              => Optional[String],
  Optional[frequency]            => Optional[Wazuh::Number],
  Optional[query]                => Optional[String],
  Optional[command]              => Optional[String],
  Optional[alias]                => Optional[String],
  Optional[label]                => Struct[{
    value                  => String,
    Optional[attributes]   => Struct[{ Optional[key] => String }],
  }],
  Optional['only-future-events'] => Optional[Wazuh::Yesno],
  Optional[ignore_binaries]      => Optional[Wazuh::Yesno],
  Optional[target]               => Optional[String],
  Optional[out_format]           => Struct[{
    value                  => String,
    Optional[attributes]   => Struct[{ Optional[target] => String }],
  }],
}]
