#!/data/data/com.termux/files/usr/bin/bash

cd "$HOME/NEXORIS" || {
    echo "ERROR: NEXORIS directory not found."
    exit 1
}

cleanup() {
    printf '\033[?25h'
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if ! command -v python >/dev/null 2>&1; then
    echo "ERROR: Python is not installed."
    echo "Install it using: pkg install python"
    exit 1
fi

if [ ! -f nexoris.py ] || [ ! -f core/command_center.py ]; then
    echo "ERROR: Required NEXORIS files are missing."
    exit 1
fi

if [ -t 1 ]; then
    clear
    printf '\033[?25l'
fi

GOLD='\033[1;33m'
WHITE='\033[1;37m'
RESET='\033[0m'

printf "\n${GOLD}       N E X O R I S${RESET}\n"
printf "${WHITE}       INTELLIGENCE LABS${RESET}\n"
printf "\n       INITIALIZING SYSTEM"

for i in 1 2 3
do
    printf "."
    sleep 0.2
done

printf "\n\n${WHITE}       DETECT • ANALYSE • PROTECT${RESET}\n\n"
sleep 0.4

python -u nexoris.py
RESULT=$?

if [ "$RESULT" -ne 0 ]; then
    echo
    echo "NEXORIS exited with an error (code: $RESULT)."
    echo "Review the output above for details."
fi

exit "$RESULT"
