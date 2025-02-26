import os
import requests
from cloudproxy.providers import settings


__location__ = os.path.realpath(os.path.join(os.getcwd(), os.path.dirname(__file__)))


def set_auth(username, password):
    
    with open(os.path.join(__location__, "user_data.sh")) as file:
        filedata = file.read()

    if settings.config["no_auth"]:
        # Remove auth configuration for Squid
        filedata = filedata.replace('acl authenticated proxy_auth REQUIRED\nhttp_access allow authenticated', 'http_access allow all')
        filedata = filedata.replace('# Create password file\nsudo touch /etc/squid/passwd\nsudo htpasswd -b -c /etc/squid/passwd PROXY_USERNAME PROXY_PASSWORD\n', '')
    else:
        # Replace username and password in Squid config
        filedata = filedata.replace("PROXY_USERNAME", username)
        filedata = filedata.replace("PROXY_PASSWORD", password)

    if settings.config["only_host_ip"]:
        ip_address = requests.get('https://ipecho.net/plain').text.strip()
        # Update UFW rules
        filedata = filedata.replace("sudo ufw allow 22/tcp", f"sudo ufw allow from {ip_address} to any port 22 proto tcp")
        filedata = filedata.replace("sudo ufw allow 8899/tcp", f"sudo ufw allow from {ip_address} to any port 8899 proto tcp")
        # Update Squid access rule for specific IP
        filedata = filedata.replace("# Allow localhost", f"# Allow localhost and specific IP\nacl allowed_ip src {ip_address}")
        filedata = filedata.replace("http_access allow localhost", f"http_access allow localhost\nhttp_access allow allowed_ip")

    return filedata
