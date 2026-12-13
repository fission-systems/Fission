# Workspace environment image for the docker-ssh recipe. Build with
# scripts/orca-vm/docker-image.sh build (context: scripts/orca-vm).
FROM ubuntu:24.04
COPY provision.sh orca-git-ssh /opt/orca-provision/
RUN bash /opt/orca-provision/provision.sh orca \
 && echo 'CARGO_BUILD_JOBS=4' >> /etc/environment \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
COPY docker/entrypoint.sh /usr/local/bin/orca-docker-ssh-entrypoint
RUN chmod 0755 /usr/local/bin/orca-docker-ssh-entrypoint
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/orca-docker-ssh-entrypoint"]
