// VigiCortex log shipper — Généré par vigicortex-enroll.sh (ne pas éditer à la main).
// Sources : systemd journal + fichiers sélectionnés + containers docker.
// Destination : gateway du hub (HTTP basic auth) → Loki. Le hub n'a AUCUN accès vers cette machine.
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
  }
  external_labels = { host = "{{HOST}}" }
}
