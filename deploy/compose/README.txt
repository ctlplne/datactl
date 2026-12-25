datactl with Docker Compose. See docs/operators/install.md, section "Containers with Compose".

  docker load -i datactl_<version>_image_oci.tar     once
  docker compose up -d
  docker compose logs datactl | grep -A2 "Set up datactl"

Nothing in this directory needs editing.
