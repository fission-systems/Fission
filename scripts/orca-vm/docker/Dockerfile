# Workspace environment image for the docker-ssh recipe. Build with
# scripts/orca-vm/image.sh docker build (context: scripts/orca-vm).
FROM ubuntu:24.04
COPY provision.sh orca-git-ssh /opt/orca-provision/
# The container is limited to a few CPUs of a shared machine.
RUN bash /opt/orca-provision/provision.sh orca \
 && printf 'CARGO_BUILD_JOBS=4\nNEXTEST_TEST_THREADS=4\n' >> /etc/environment \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
COPY docker/entrypoint.sh /usr/local/bin/orca-docker-ssh-entrypoint
RUN chmod 0755 /usr/local/bin/orca-docker-ssh-entrypoint
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/orca-docker-ssh-entrypoint"]
