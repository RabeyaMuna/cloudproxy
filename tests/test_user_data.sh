#!/bin/bash

# Update package list and install required packages
sudo apt-get update
sudo apt-get install -y ca-certificates squid ssl-cert

# Create self-signed SSL certificate
sudo mkdir -p /etc/squid/ssl
cd /etc/squid/ssl
sudo openssl req -new -newkey rsa:2048 -days 365 -nodes -x509 -keyout squid.pem -out squid.pem \
    -subj "/C=US/ST=State/L=City/O=Organization/CN=cloudproxy"
sudo chmod 400 squid.pem

# Configure squid
sudo cat > /etc/squid/squid.conf << EOF
# Basic settings
http_port 8899 ssl-bump cert=/etc/squid/ssl/squid.pem generate-host-certificates=on dynamic_cert_mem_cache_size=4MB

# Access controls
acl SSL_ports port 443
acl Safe_ports port 80          # http
acl Safe_ports port 21          # ftp
acl Safe_ports port 443         # https
acl Safe_ports port 70          # gopher
acl Safe_ports port 210         # wais
acl Safe_ports port 1025-65535  # unregistered ports
acl Safe_ports port 280         # http-mgmt
acl Safe_ports port 488         # gss-http
acl Safe_ports port 591         # filemaker
acl Safe_ports port 777         # multiling http

# Authentication
auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd
auth_param basic realm Proxy
acl authenticated proxy_auth REQUIRED
http_access allow authenticated

# Deny requests to certain unsafe ports
http_access deny !Safe_ports

# Deny CONNECT to other than secure SSL ports
http_access deny CONNECT !SSL_ports

# Allow localhost
http_access allow localhost manager
http_access allow localhost

# SSL Bump rules
acl step1 at_step SslBump1
ssl_bump peek step1
ssl_bump bump all

# And finally deny all other access to this proxy
http_access deny all

# Cache settings
cache_dir ufs /var/spool/squid 100 16 256
coredump_dir /var/spool/squid
refresh_pattern ^ftp:           1440    20%     10080
refresh_pattern ^gopher:        1440    0%      1440
refresh_pattern -i (/cgi-bin/|\?) 0     0%      0
refresh_pattern .               0       20%     4320
visible_hostname cloudproxy
EOF

# Create password file
sudo touch /etc/squid/passwd
sudo htpasswd -b -c /etc/squid/passwd testingusername testinguserpassword

# Setup firewall
sudo ufw default deny incoming
sudo ufw allow 22/tcp
sudo ufw allow 8899/tcp
sudo ufw --force enable

# Enable and start service
sudo systemctl enable squid
sudo systemctl restart squid

# Wait for service to start
sleep 5
