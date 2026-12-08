# Infra list watch — 2026-12-08 18:41 UTC

| source | entries | +added | -removed | %change | status |
|---|---|---|---|---|---|
| aws_ip_ranges | 17907 | 7 | 12 | 0.11 | ok |
| m365_endpoints | 303 | 0 | 0 | 0.0 | ok |
| m365_gcc_high | 127 | 0 | 0 | 0.0 | ok |
| m365_dod | 121 | 0 | 0 | 0.0 | ok |
| m365_china | 135 | 0 | 0 | 0.0 | ok |
| gcp_cloud | 1163 | 10 | 0 | 0.87 | ok |
| gcp_goog | 148 | 0 | 0 | 0.0 | ok |
| azure_service_tags | 104009 | 3623 | 12194 | 14.05 | ALERT: changed 14.0% of entries (threshold 10%) |
| cloudflare_ips | 22 | 0 | 0 | 0.0 | ok |
| github_meta | 8523 | 0 | 0 | 0.0 | ok |
| zoom_ips | 136 | 0 | 0 | 0.0 | ok |
| atlassian_ips | 975 | 0 | 0 | 0.0 | ok |
| okta_ips | 3196 | 128 | 112 | 7.55 | ok |
| fastly_ips | 24 | 0 | 0 | 0.0 | ok |
| oci_ips | 1189 | 0 | 0 | 0.0 | ok |
| digitalocean_ips | 1245 | 0 | 0 | 0.0 | ok |
| stripe_ips | 177 | 0 | 0 | 0.0 | ok |

## aws_ip_ranges
- added: `v4|ap-southeast-3|AMAZON|1.178.86.0/24`
- added: `v4|ap-southeast-3|EC2|1.178.86.0/24`
- added: `v4|ap-southeast-4|AMAZON|16.27.196.0/23`
- added: `v4|us-east-1|AMAZON|32.202.236.0/23`
- added: `v6|us-east-1|AMAZON|2620:107:4000:8c00::/56`
- removed: `v4|us-west-2|AMAZON|16.21.100.0/22`
- removed: `v4|us-west-2|AMAZON|16.21.104.0/22`
- removed: `v4|us-west-2|AMAZON|16.21.108.0/22`
- removed: `v4|us-west-2|AMAZON|16.21.96.0/22`
- removed: `v4|us-west-2|EC2|16.21.100.0/22`

## gcp_cloud
- added: `v4|europe-central2|Google Cloud|34.183.176.0/24`
- added: `v4|europe-central2|Google Cloud|34.184.175.0/24`
- added: `v4|me-central2|Google Cloud|34.183.177.0/24`
- added: `v4|me-central2|Google Cloud|34.184.176.0/24`
- added: `v4|us-east4|Google Cloud|34.183.175.0/24`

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
- added: `okta|apac|core|13.239.167.127/32`
- added: `okta|apac|pam|13.208.128.48/32`
- added: `okta|apac|pam|16.209.24.105/32`
- added: `okta|apac|pam|54.251.187.20/32`
- added: `okta|apac|workflows|13.239.167.127/32`
- removed: `okta|apac|core|3.104.227.86/32`
- removed: `okta|apac|pam|16.208.20.34/32`
- removed: `okta|apac|pam|18.142.164.37/32`
- removed: `okta|apac|pam|56.155.23.86/32`
- removed: `okta|apac|workflows|3.104.227.86/32`
