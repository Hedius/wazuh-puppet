# @summary A Wazuh time value: seconds, or a number with an s, m, h, d or w suffix.
type Wazuh::Interval = Variant[Integer[0], Pattern[/\A[0-9]+[smhdw]?\z/]]
