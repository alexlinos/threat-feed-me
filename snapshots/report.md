# Infra list watch — 2026-12-19 12:25 UTC

| source | entries | +added | -removed | %change | status |
|---|---|---|---|---|---|
| aws_ip_ranges | 17987 | 6 | 0 | 0.03 | ok |
| m365_endpoints | 303 | 22 | 22 | 14.52 | ALERT: changed 14.5% of entries (threshold 10%) |
| m365_gcc_high | 127 | 14 | 14 | 22.05 | ALERT: changed 22.0% of entries (threshold 10%) |
| m365_dod | 121 | 10 | 10 | 16.53 | ALERT: changed 16.5% of entries (threshold 10%) |
| m365_china | 135 | 19 | 19 | 28.15 | ALERT: changed 28.1% of entries (threshold 10%) |
| gcp_cloud | 1169 | 0 | 0 | 0.0 | ok |
| gcp_goog | 148 | 0 | 0 | 0.0 | ok |
| azure_service_tags | 100883 | 968 | 12665 | 12.11 | ALERT: changed 12.1% of entries (threshold 10%) |
| cloudflare_ips | 22 | 0 | 0 | 0.0 | ok |
| github_meta | 7674 | 467 | 1340 | 21.14 | ALERT: changed 21.1% of entries (threshold 10%) |
| zoom_ips | 136 | 0 | 0 | 0.0 | ok |
| atlassian_ips | 978 | 0 | 0 | 0.0 | ok |
| okta_ips | 3213 | 126 | 128 | 7.9 | ok |
| fastly_ips | 24 | 0 | 0 | 0.0 | ok |
| oci_ips | 1189 | 0 | 0 | 0.0 | ok |
| digitalocean_ips | 1246 | 0 | 0 | 0.0 | ok |
| stripe_ips | 177 | 0 | 0 | 0.0 | ok |

## aws_ip_ranges
- added: `v4|ap-south-1|AMAZON|16.4.204.0/23`
- added: `v4|eusc-de-east-1|AMAZON|51.151.0.0/18`
- added: `v4|eusc-de-east-1|EC2|51.151.0.0/18`
- added: `v4|us-south-1|AMAZON|15.248.167.28/31`
- added: `v6|eusc-de-east-1|AMAZON|2001:3fc1:6000::/36`

## m365_endpoints
- added: `ip|MicrosoftTeams|Allow|2603:1027::/48`
- added: `ip|MicrosoftTeams|Allow|2603:1037::/48`
- added: `ip|MicrosoftTeams|Allow|2603:1047::/48`
- added: `ip|MicrosoftTeams|Allow|2603:1057::/48`
- added: `ip|MicrosoftTeams|Allow|2603:1063::/38`
- removed: `ip|Skype|Allow|2603:1027::/48`
- removed: `ip|Skype|Allow|2603:1037::/48`
- removed: `ip|Skype|Allow|2603:1047::/48`
- removed: `ip|Skype|Allow|2603:1057::/48`
- removed: `ip|Skype|Allow|2603:1063::/38`

## m365_gcc_high
- added: `ip|MicrosoftTeams|Allow|104.212.44.0/22`
- added: `ip|MicrosoftTeams|Allow|13.72.144.0/20`
- added: `ip|MicrosoftTeams|Allow|2001:489a:2240::/44`
- added: `ip|MicrosoftTeams|Allow|52.127.88.0/21`
- added: `ip|MicrosoftTeams|Allow|57.16.0.0/17`
- removed: `ip|Skype|Allow|104.212.44.0/22`
- removed: `ip|Skype|Allow|13.72.144.0/20`
- removed: `ip|Skype|Allow|2001:489a:2240::/44`
- removed: `ip|Skype|Allow|52.127.88.0/21`
- removed: `ip|Skype|Allow|57.16.0.0/17`

## m365_dod
- added: `ip|MicrosoftTeams|Optimize|104.212.32.0/22`
- added: `ip|MicrosoftTeams|Optimize|13.72.128.0/20`
- added: `ip|MicrosoftTeams|Optimize|195.134.240.0/22`
- added: `ip|MicrosoftTeams|Optimize|2001:489a:2250::/44`
- added: `ip|MicrosoftTeams|Optimize|52.127.64.0/21`
- removed: `ip|Skype|Optimize|104.212.32.0/22`
- removed: `ip|Skype|Optimize|13.72.128.0/20`
- removed: `ip|Skype|Optimize|195.134.240.0/22`
- removed: `ip|Skype|Optimize|2001:489a:2250::/44`
- removed: `ip|Skype|Optimize|52.127.64.0/21`

## m365_china
- added: `ip|MicrosoftTeams|Allow|159.27.160.0/21`
- added: `ip|MicrosoftTeams|Allow|2406:e500:4a00::/39`
- added: `ip|MicrosoftTeams|Allow|40.72.124.128/28`
- added: `ip|MicrosoftTeams|Allow|42.159.162.32/27`
- added: `ip|MicrosoftTeams|Allow|42.159.162.64/27`
- removed: `ip|Skype|Allow|159.27.160.0/21`
- removed: `ip|Skype|Allow|2406:e500:4a00::/39`
- removed: `ip|Skype|Allow|40.72.124.128/28`
- removed: `ip|Skype|Allow|42.159.162.32/27`
- removed: `ip|Skype|Allow|42.159.162.64/27`

## azure_service_tags
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|23.103.173.96/27`
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404::/47`
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1061:13f4:400::/56`
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1061:1600:c010::/60`
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1063:2001:c010::/60`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:1000::/52`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:100::/56`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:10::/60`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:2000::/51`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:200::/55`

## github_meta
- added: `meta|actions|100.48.26.188/32`
- added: `meta|actions|13.104.173.192/27`
- added: `meta|actions|130.107.0.0/16`
- added: `meta|actions|132.220.0.0/16`
- added: `meta|actions|134.149.0.0/17`
- removed: `meta|actions|130.107.0.0/22`
- removed: `meta|actions|130.107.128.0/17`
- removed: `meta|actions|130.107.16.0/20`
- removed: `meta|actions|130.107.32.0/19`
- removed: `meta|actions|130.107.4.0/23`

## okta_ips
- added: `okta|apac|core|13.158.162.209/32`
- added: `okta|apac|core|13.197.122.150/32`
- added: `okta|apac|core|15.168.23.198/32`
- added: `okta|apac|core|3.114.215.158/32`
- added: `okta|apac|core|32.237.2.229/32`
- removed: `okta|apac|core|13.192.105.206/32`
- removed: `okta|apac|core|16.208.170.35/32`
- removed: `okta|apac|core|3.104.239.101/32`
- removed: `okta|apac|core|3.113.196.207/32`
- removed: `okta|apac|core|35.74.191.239/32`
