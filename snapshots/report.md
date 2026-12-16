# Infra list watch — 2026-12-16 17:22 UTC

| source | entries | +added | -removed | %change | status |
|---|---|---|---|---|---|
| aws_ip_ranges | 17973 | 12 | 0 | 0.07 | ok |
| m365_endpoints | 303 | 0 | 0 | 0.0 | ok |
| m365_gcc_high | 127 | 0 | 0 | 0.0 | ok |
| m365_dod | 121 | 0 | 0 | 0.0 | ok |
| m365_china | 135 | 0 | 0 | 0.0 | ok |
| gcp_cloud | 1169 | 0 | 0 | 0.0 | ok |
| gcp_goog | 148 | 0 | 0 | 0.0 | ok |
| azure_service_tags | 100883 | 968 | 12665 | 12.11 | ALERT: changed 12.1% of entries (threshold 10%) |
| cloudflare_ips | 22 | 0 | 0 | 0.0 | ok |
| github_meta | 7672 | 465 | 1340 | 21.12 | ALERT: changed 21.1% of entries (threshold 10%) |
| zoom_ips | 136 | 0 | 0 | 0.0 | ok |
| atlassian_ips | 978 | 0 | 0 | 0.0 | ok |
| okta_ips | 3211 | 80 | 82 | 5.04 | ok |
| fastly_ips | 24 | 0 | 0 | 0.0 | ok |
| oci_ips | 1189 | 0 | 0 | 0.0 | ok |
| digitalocean_ips | 1246 | 0 | 0 | 0.0 | ok |
| stripe_ips | 177 | 0 | 0 | 0.0 | ok |

## aws_ip_ranges
- added: `v4|ap-south-2|AMAZON|16.113.212.0/23`
- added: `v4|eu-west-1|AMAZON|3.33.4.0/24`
- added: `v4|eu-west-1|AMAZON|35.34.107.0/24`
- added: `v4|eu-west-1|AMAZON|35.34.108.0/24`
- added: `v4|eu-west-1|AMAZON|69.107.13.208/29`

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
- added: `okta|apac|core|15.168.200.181/32`
- added: `okta|apac|core|52.192.65.26/32`
- added: `okta|apac|core|52.62.57.67/32`
- added: `okta|apac|workflows|15.168.200.181/32`
- added: `okta|apac|workflows|52.192.65.26/32`
- removed: `okta|apac|core|13.208.83.114/32`
- removed: `okta|apac|core|13.231.61.119/32`
- removed: `okta|apac|core|52.65.107.226/32`
- removed: `okta|apac|workflows|13.208.83.114/32`
- removed: `okta|apac|workflows|13.231.61.119/32`
