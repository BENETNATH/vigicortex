// VigiCortex log shipper — Généré par vigicortex-enroll.sh (ne pas éditer à la main).
// Sources : systemd journal + fichiers sélectionnés + containers docker.
// Destination : gateway du hub (TLS D24, certificat vérifié contre la CA
// épinglée /etc/vigicortex/ca.crt — bloc tls_config ci-dessous ; basic auth par cible)
// → Loki. Le hub n'a AUCUN accès vers cette machine.
// Schéma : Grafana Alloy v1.21 (labels sur les sources, external_labels sur l'écriture).

loki.source.journal "journal" {
  labels = { host = "{{HOST}}" }
  forward_to = [loki.write.hub.receiver]
}
{{FILE_BLOCK}}{{DOCKER_BLOCK}}
loki.write "hub" {
  endpoint {
    url = "{{LOKI_URL}}/loki/api/v1/push"
    basic_auth {
      username = "{{LOKI_USER}}"
      password = "{{LOKI_PASS}}"
    }
    // D24 (audit) : gateway en TLS — CA épinglée du labo (posée par le
    // bootstrap). Générée par gen_alloy.py (--loki-ca) quand le canal est
    // https (schéma loki.write Alloy v1.22 : tls_config / ca_file).
    tls_config {
      ca_file = "/etc/vigicortex/ca.crt"
    }
  }
  external_labels = { host = "{{HOST}}" }
}
