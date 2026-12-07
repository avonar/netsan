interfaces {
    ethernet eth0 {
        address 5.9.10.11/26
        description "WAN uplink"
    }
    wireguard wg0 {
        address 10.16.1.1/24
        listen-port 51820
        peer PNcA+DAqV64W7LkvHyE6UFzWac146qZHnwzLcRb8ePw= {
            allowed-ips 10.16.1.50/32
            endpoint 91.198.174.192:51820
            preshared-key MPbz6l0+NmLQmK4KXXsaZFlkjtGAJJH3+kBL+El3kKk=
        }
        private-key Hp5IROs0WdrVHCYN+nbiVaveBZvZ90+b/XlKe+F1Pcc=
        route-allowed-ips true
    }
}
service {
    snmp {
        community s3cr3tCommunity {
            authorization ro
        }
    }
}
system {
    host-name ubnt-5-9-10-11
    login {
        user admin {
            authentication {
                encrypted-password $6$Qx1n2yHf$4vYk0yJ6yP3G8l0bq5j3cG4wLr7bD0m3X1Ff8m4T6yq2Hc5sDd8pVv0Q1nZ9w
                plaintext-password ""
            }
        }
    }
}
/* Warning: Do not remove the following line. */
/* === vyatta-config-version: "config-management@1:system@4" === */
