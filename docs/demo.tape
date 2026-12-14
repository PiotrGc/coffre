# Démo du README : docs/demo.gif, générée par vhs (Charm), dans son image Docker officielle épinglée par
# digest. Coffre jetable, mot de passe maître fictif ; XDG_RUNTIME_DIR est un tmpfs du conteneur :
#   docker run --rm -v "$PWD":/vhs -v ~/.local/bin/coffre:/usr/local/bin/coffre:ro \
#     --tmpfs /run/user/1000:mode=700 -e XDG_RUNTIME_DIR=/run/user/1000 \
#     ghcr.io/charmbracelet/vhs@sha256:7aeb3b71e4bb872e0177b6945a622c252ee9ced46b7a0007ede1b96c557799ca docs/demo.tape
Output docs/demo.gif
Set Shell bash
Set FontSize 18
Set Width 1200
Set Height 680
Set Padding 20
Set Theme "Dracula"
Set TypingSpeed 35ms

Hide
Type "mkdir -p /tmp/demo && cd /tmp/demo && export LANG=C.UTF-8 PS1='$ ' && clear" Enter
Show

Type "export COFFRE_FICHIER=/tmp/demo/coffre.chiffre" Enter
Type "coffre init" Enter
Sleep 800ms
Type "mot-de-passe-de-demo" Enter
Sleep 500ms
Type "mot-de-passe-de-demo" Enter
Sleep 3s
Type "coffre generer grafana_admin_password" Enter
Sleep 800ms
Type "mot-de-passe-de-demo" Enter
Sleep 4500ms
Type "coffre lister" Enter
Sleep 800ms
Type "mot-de-passe-de-demo" Enter
Sleep 3s
Type "od -A d -c coffre.chiffre | head -2   # en-tête en clair, le reste chiffré" Enter
Sleep 2s
Type "coffre deverrouiller" Enter
Sleep 800ms
Type "mot-de-passe-de-demo" Enter
Sleep 3s
Type "ls -l $XDG_RUNTIME_DIR/coffre/; df -t tmpfs --output=target $XDG_RUNTIME_DIR" Enter
Sleep 2s
Type "coffre verrouiller && ls $XDG_RUNTIME_DIR" Enter
Sleep 4s
