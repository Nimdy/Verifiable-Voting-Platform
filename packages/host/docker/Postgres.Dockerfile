FROM postgres:16
COPY init-db.sh /docker-entrypoint-initdb.d/10-vvp.sh
RUN chmod 755 /docker-entrypoint-initdb.d/10-vvp.sh
