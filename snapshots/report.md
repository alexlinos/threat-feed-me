# Infra list watch — 2026-12-15 02:00 UTC

| source | entries | +added | -removed | %change | status |
|---|---|---|---|---|---|
| aws_ip_ranges | 17952 | 11 | 2 | 0.07 | ok |
| m365_endpoints | 303 | 0 | 0 | 0.0 | ok |
| m365_gcc_high | 127 | 0 | 0 | 0.0 | ok |
| m365_dod | 121 | 0 | 0 | 0.0 | ok |
| m365_china | 135 | 0 | 0 | 0.0 | ok |
| gcp_cloud | 1163 | 0 | 0 | 0.0 | ok |
| gcp_goog | 148 | 0 | 0 | 0.0 | ok |
| azure_service_tags | 104009 | 3623 | 12194 | 14.05 | ALERT: changed 14.0% of entries (threshold 10%) |
| cloudflare_ips | 22 | 0 | 0 | 0.0 | ok |
| github_meta | 8547 | 0 | 0 | 0.0 | ok |
| zoom_ips | 136 | 0 | 0 | 0.0 | ok |
| atlassian_ips | 975 | 0 | 0 | 0.0 | ok |
| okta_ips | 3210 | 129 | 117 | 7.69 | ok |
| fastly_ips | 24 | 0 | 0 | 0.0 | ok |
| oci_ips | 1189 | 0 | 0 | 0.0 | ok |
| digitalocean_ips | 1246 | 0 | 0 | 0.0 | ok |
| stripe_ips | 177 | 0 | 0 | 0.0 | ok |

## aws_ip_ranges
- added: `v4|us-east-2|AMAZON|16.15.136.0/22`
- added: `v4|us-east-2|AMAZON|16.15.140.0/22`
- added: `v4|us-east-2|AMAZON|16.15.144.0/22`
- added: `v4|us-east-2|EC2|16.15.136.0/22`
- added: `v4|us-east-2|EC2|16.15.140.0/22`
- removed: `v4|ap-southeast-3|AMAZON|1.178.86.0/24`
- removed: `v4|ap-southeast-3|EC2|1.178.86.0/24`

## azure_service_tags
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404::/47`
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1061:1600:c010::/60`
- added: `cidr|AzureCloud.australiacentral|australiacentral|2603:1010:304::/47`
- added: `cidr|AzureCloud.australiacentral|australiacentral|2603:1061:1600:c000::/60`
- added: `cidr|AzureCloud.australiaeast|australiaeast|172.146.0.0/17`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:1000::/52`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:100::/56`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:10::/60`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:2000::/51`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:200::/55`

## okta_ips
- added: `okta|apac|core|13.159.232.227/32`
- added: `okta|apac|core|13.210.93.145/32`
- added: `okta|apac|core|13.236.22.141/32`
- added: `okta|apac|core|52.63.110.3/32`
- added: `okta|apac|core|52.63.18.113/32`
- removed: `okta|apac|core|13.193.14.184/32`
- removed: `okta|apac|core|13.236.255.36/32`
- removed: `okta|apac|core|13.236.61.26/32`
- removed: `okta|apac|core|15.134.122.246/32`
- removed: `okta|apac|core|32.236.151.125/32`
