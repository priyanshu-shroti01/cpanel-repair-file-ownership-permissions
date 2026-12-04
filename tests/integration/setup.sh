#!/bin/bash
# Runs as root inside the throwaway container: fakes just enough of cPanel,
# creates an account laid out like a real cPanel account (group nobody on
# public_html, group mail on etc/, LiteSpeed lscache owned by nobody), plants
# the kind of damage the plugin exists to fix, then runs the real installer.
set -euo pipefail
mkdir -p /usr/local/cpanel/base /var/cpanel/users /usr/local/cpanel/3rdparty/bin
echo 11.130.0.1 > /usr/local/cpanel/version
groupadd -g 5078 alice; useradd -u 5074 -g 5078 -m -d /home/alice alice
groupadd -g 5100 other;     useradd -u 5100 -g 5100 -m -d /home/other other
touch /var/cpanel/users/alice /var/cpanel/users/other
useradd -r -d /var/lib/svc -m svcacct   # a non-cPanel system account
H=/home/alice
mkdir -p $H/public_html/wp-content/uploads $H/public_html/cgi-bin $H/etc/example.com \
         $H/mail/new $H/lscache/a $H/.htpasswds $H/.cagefs/tmp $H/tmp $H/.ssh
echo '<?php' > $H/public_html/index.php
echo 'x' > $H/public_html/wp-content/uploads/photo.jpg
printf '#!/bin/sh\necho hi\n' > $H/public_html/cgi-bin/run.cgi
echo 'u:x' > $H/etc/example.com/passwd; echo 'u:x' > $H/etc/example.com/shadow
echo k > $H/.ssh/authorized_keys
chown -R alice:alice $H
chmod 0750 $H/public_html $H/etc $H/.htpasswds; chmod 0751 $H $H/mail; chmod 0700 $H/.ssh; chmod 0600 $H/.ssh/authorized_keys
chgrp nobody $H/public_html $H/.htpasswds
chgrp mail $H/etc $H/etc/example.com $H/etc/example.com/passwd
chmod 0640 $H/etc/example.com/passwd $H/etc/example.com/shadow
chown -R nobody:alice $H/lscache; chmod 2770 $H/lscache
# the real problems the tool exists to fix
chown nobody:nobody $H/public_html/wp-content/uploads $H/public_html/wp-content/uploads/photo.jpg
chmod 0777 $H/public_html/wp-content/uploads $H/public_html/cgi-bin/run.cgi
chmod 0666 $H/public_html/index.php
chown root:root $H/tmp
cd /src && bash installer.sh </dev/null >/tmp/install.log 2>&1 || { cat /tmp/install.log; exit 1; }
mkdir $H/d2; echo z > $H/d2/f; chown nobody:nobody $H/d2/f; chmod 0666 $H/d2/f
ln -s /etc/shadow $H/d2/l; chown -h alice:alice $H/d2/l; chown alice:alice $H/d2
