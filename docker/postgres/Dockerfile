FROM postgres:18-alpine

# Match appuser in the Leetha image for Unix-socket peer authentication.
RUN adduser -S -D -H -G nogroup -u 999 leetha
COPY init.sql /docker-entrypoint-initdb.d/10-leetha.sql
