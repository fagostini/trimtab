systemctl daemon-reload 2>/dev/null || :
if [ "$1" -eq 1 ]; then
    printf 'Trimtab is installed. To start reporting:\n  1. sudo install -Dm644 /usr/share/doc/trimtab/agent.env.example /etc/trimtab/agent.env  (then edit it)\n  2. sudo install -m600 /dev/null /etc/trimtab/ntfy-token  (then put the token in)\n  3. sudo systemctl enable --now trimtab.timer\nSee what it reports with:  trimtab report\n'
fi
