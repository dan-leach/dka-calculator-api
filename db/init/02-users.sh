#!/bin/bash
# Creates the two application users. Run by the MySQL image's entrypoint on
# first start, while its temporary server is listening on the local socket.
# Self-contained (plain mysql client) because Docker Desktop on Windows mounts
# files as executable, so the entrypoint executes this rather than sourcing it.
#
# Privileges mirror Kualo as reported on 03/12/2026: the "select" user has
# SELECT, INSERT, UPDATE on the database (decrypt.js writes tbl_decrypt with it),
# plus DELETE (added 03/12/2026) so decrypt.js can empty the decrypt tables
# at the start of each run. Apply the same on Kualo.
# The insert user's Kualo privileges were not checked; it is given the same
# (UPDATE ... WHERE needs SELECT as well as UPDATE).
set -e

for var in SELECT_USER SELECT_KEY INSERT_USER INSERT_KEY MYSQL_DATABASE MYSQL_ROOT_PASSWORD; do
  if [ -z "${!var}" ]; then
    echo "02-users.sh: $var is not set (run npm run setup first)" >&2
    exit 1
  fi
done

MYSQL_PWD="${MYSQL_ROOT_PASSWORD}" mysql --protocol=socket -uroot --database=mysql <<-EOSQL
  CREATE USER '${SELECT_USER}'@'%' IDENTIFIED BY '${SELECT_KEY}';
  GRANT SELECT, INSERT, UPDATE, DELETE ON \`${MYSQL_DATABASE}\`.* TO '${SELECT_USER}'@'%';
  CREATE USER '${INSERT_USER}'@'%' IDENTIFIED BY '${INSERT_KEY}';
  GRANT SELECT, INSERT, UPDATE ON \`${MYSQL_DATABASE}\`.* TO '${INSERT_USER}'@'%';
  FLUSH PRIVILEGES;
EOSQL
