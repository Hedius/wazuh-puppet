# @summary A password the Wazuh 5.0 packages accept.
#
# 12 to 64 characters from A-Z a-z 0-9 . , _ + : @ % ^ = ~ - (the packages
# also require one character of each of the four classes; see
# wazuh::assert_password).
type Wazuh::Password = Pattern[/\A[A-Za-z0-9.,_+:@%^=~-]{12,64}\z/]
