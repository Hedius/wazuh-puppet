require 'spec_helper'

describe 'wazuh::manager_xml' do
  it 'writes the backup database attribute' do
    is_expected.to run.with_params({ 'wdb' => { 'backup' => { 'global' => { 'enabled' => true } } } })
                      .and_return(%(  <wdb>\n    <backup database="global">\n      <enabled>yes</enabled>\n    </backup>\n  </wdb>\n))
  end

  it 'writes a value hash as attributes and text' do
    is_expected.to run.with_params({ 'force' => { 'disconnected_time' => { 'enabled' => false, 'value' => '0' } } })
                      .and_return(%(  <force>\n    <disconnected_time enabled="no">0</disconnected_time>\n  </force>\n))
  end

  it 'writes list items and comma lists' do
    is_expected.to run.with_params({ 'hosts' => ['a', 'b'], 'protocol' => ['tcp', 'udp'] })
                      .and_return(%(  <hosts>\n    <host>a</host>\n    <host>b</host>\n  </hosts>\n  <protocol>tcp,udp</protocol>\n))
  end
end
