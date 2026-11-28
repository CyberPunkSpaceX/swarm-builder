"""Stack files for the one-click add-ons. Image tags are pinned; bump them here."""

IMAGES = {
    "npm": "jc21/nginx-proxy-manager:2.12.3",
    "mariadb": "mariadb:11.4",
    "portainer": "portainer/portainer-ce:2.21.5",
    "portainer_agent": "portainer/agent:2.21.5",
    "dozzle": "amir20/dozzle:v8.10.0",
    "uptime_kuma": "louislam/uptime-kuma:1.23.16",
}

# name -> (title, ports blurb, needs_secret)
CATALOG = {
    "npm": ("Nginx Proxy Manager", "80/443 host mode, admin :81. VIP should follow npm_app.", True),
    "portainer": ("Portainer CE", "UI :9443, agent on every node", False),
    "dozzle": ("Dozzle", "live container logs for the whole swarm on :8888", False),
    "uptime_kuma": ("Uptime Kuma", "status checks on :3001 (pinned to leader, SQLite stays local)", False),
}


def npm(mp):
    return f"""version: "3.8"
services:
  app:
    image: {IMAGES['npm']}
    ports:
      - {{target: 80, published: 80, mode: host}}
      - {{target: 443, published: 443, mode: host}}
      - {{target: 81, published: 81, mode: host}}
    environment:
      DB_MYSQL_HOST: db
      DB_MYSQL_PORT: "3306"
      DB_MYSQL_USER: npm
      DB_MYSQL_NAME: npm
      DB_MYSQL_PASSWORD__FILE: /run/secrets/npm_db_password
    secrets: [npm_db_password]
    volumes:
      - {mp}/npm/data:/data
      - {mp}/npm/letsencrypt:/etc/letsencrypt
    deploy:
      replicas: 1
      placement:
        constraints: [node.role == manager]
  db:
    image: {IMAGES['mariadb']}
    environment:
      MARIADB_RANDOM_ROOT_PASSWORD: "1"
      MARIADB_DATABASE: npm
      MARIADB_USER: npm
      MARIADB_PASSWORD_FILE: /run/secrets/npm_db_password
    secrets: [npm_db_password]
    volumes:
      - {mp}/npm/mysql:/var/lib/mysql
    deploy:
      replicas: 1
secrets:
  npm_db_password:
    external: true
"""


def portainer(mp):
    return f"""version: "3.8"
services:
  agent:
    image: {IMAGES['portainer_agent']}
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /var/lib/docker/volumes:/var/lib/docker/volumes
    networks: [agent_network]
    deploy:
      mode: global
      placement:
        constraints: [node.platform.os == linux]
  portainer:
    image: {IMAGES['portainer']}
    command: -H tcp://tasks.agent:9001 --tlsskipverify
    ports: ["9443:9443", "8000:8000"]
    volumes:
      - {mp}/portainer:/data
    networks: [agent_network]
    deploy:
      replicas: 1
      placement:
        constraints: [node.role == manager]
networks:
  agent_network:
    driver: overlay
    attachable: true
"""


def dozzle(_mp):
    return f"""version: "3.8"
services:
  dozzle:
    image: {IMAGES['dozzle']}
    environment:
      DOZZLE_MODE: swarm
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    ports: ["8888:8080"]
    deploy:
      mode: global
"""


def uptime_kuma(_mp):
    return f"""version: "3.8"
services:
  kuma:
    image: {IMAGES['uptime_kuma']}
    ports: ["3001:3001"]
    volumes:
      - kuma_data:/app/data
    deploy:
      replicas: 1
      placement:
        constraints: [node.hostname == __LEADER__]
volumes:
  kuma_data:
"""


RENDER = {"npm": npm, "portainer": portainer, "dozzle": dozzle, "uptime_kuma": uptime_kuma}
DATA_DIRS = {
    "npm": ["npm/data", "npm/letsencrypt", "npm/mysql"],
    "portainer": ["portainer"],
    "dozzle": [],
    "uptime_kuma": [],
}
