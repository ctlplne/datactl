datactl with Docker Compose. See docs/operators/install.md, section "Containers with Compose".

  docker load -i datactl_<version>_image_oci.tar     once
  docker compose up -d
  docker compose exec -T datactl /usr/local/bin/datactl setup-code --data /var/lib/datactl

Nothing in this directory needs editing.
