systemctl daemon-reload 2>/dev/null || :
# rpm has no purge: /etc/trimtab (settings, token) stays; the agent's state goes.
if [ "$1" -eq 0 ]; then
    rm -rf /var/lib/private/trimtab /var/lib/trimtab /var/cache/private/trimtab /var/cache/trimtab
fi
