# Copyright (C) 2015, Wazuh Inc.
# @summary Sets a list key in a flat YAML file, in block style.
#
# @api private
#
# `opensearch.yml` writes its lists in block style (`key:` followed by one
# `- item` line each), which file_line cannot replace. This replaces the key
# line and the item lines that follow it, or appends the block when the key is
# missing, and runs only when the result differs from the file. Owner and mode
# of the file are kept.
#
# @param file
#   The YAML file.
# @param key
#   The top-level key, for example `discovery.seed_hosts`.
# @param values
#   The items, each written as JSON (a quoted string for a string).
define wazuh::yaml_list (
  Stdlib::Absolutepath $file,
  String[1] $key,
  Array[Data] $values,
) {
  assert_private()

  $block = $values.empty ? {
    true    => "${key}: []",
    default => (["${key}:"] + $values.map |$v| { "- ${stdlib::to_json($v)}" }).join("\n"),
  }

  $awk = @(AWK)
    BEGIN { k = ENVIRON["WAZUH_YAML_KEY"] ":"; n = length(k) }
    skip && /^[ \t]*-([ \t]|$)/ { next }
    { skip = 0 }
    substr($0, 1, n) == k { if (!done) print ENVIRON["WAZUH_YAML_BLOCK"]; skip = 1; done = 1; next }
    { print }
    END { if (!done) print ENVIRON["WAZUH_YAML_BLOCK"] }
    | AWK

  $render = 'umask 077; t=$(mktemp) || exit 1; awk "$WAZUH_YAML_AWK" "$WAZUH_YAML_FILE" > "$t"'

  exec { "set ${key} in ${file}":
    provider    => 'shell',
    path        => ['/usr/bin', '/bin', '/usr/sbin', '/sbin'],
    environment => [
      "WAZUH_YAML_FILE=${file}",
      "WAZUH_YAML_KEY=${key}",
      "WAZUH_YAML_BLOCK=${block}",
      "WAZUH_YAML_AWK=${awk}",
    ],
    command     => "${render} && cat \"\$t\" > \"\$WAZUH_YAML_FILE\"; r=\$?; rm -f \"\$t\"; exit \$r",
    unless      => "${render} && cmp -s \"\$t\" \"\$WAZUH_YAML_FILE\"; r=\$?; rm -f \"\$t\"; exit \$r",
  }
}
