#!/bin/bash
# Follows docs/plugin-author.md, and then docs/plugin-author-c.md, as their
# reader does: a plugin in a folder of its own, outside this repository, from an
# empty folder to a report with no failure. What it writes and runs is taken
# from the page, so a page that is wrong fails here.
#
#     scripts/test-plugin-outside.sh <new folder>
#
# Two things differ from the pages. The packages, and the examples, are those
# of the last commit here and not of the main branch; and the server is the
# one of `KMIPKIT_SERVER`, if it is given, instead of one built from a clone.
# So is `kmipkit-plugin-c`, which is beside it.
set -euo pipefail

repository="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
commit="$(git -C "$repository" rev-parse HEAD)"
guide="$repository/docs/plugin-author.md"
folder="${1:?a new folder, outside the repository}"
mkdir "$folder"
folder="$(cd "$folder" && pwd)"
case "$folder/" in
"$repository"/*)
    echo "$folder is inside the repository: a plugin there would be of its workspace" >&2
    exit 1
    ;;
esac

# The first block of the page in this language that has this text.
block() {
    awk -v language="$1" -v text="$2" '
        inside && /^```$/ { if (index(all, text)) { printf "%s", all; found = 1; exit } inside = 0 }
        inside { all = all $0 "\n" }
        !inside && $0 == "```" language { inside = 1; all = "" }
        END { if (!found) { print "the page has no such block: " text > "/dev/stderr"; exit 1 } }
    ' "$guide"
}

cd "$folder"
# 1. The folder.
bash -euxc "$(block bash 'cargo new' | sed 's/^cargo new/& --vcs none/')"
cd kmipkit-acme
dependencies="$(block toml 'kmipkit-plugin-process')"
here="git = \"file://$repository\", rev = \"$commit\""
# `cargo new` ends its file with an empty [dependencies].
sed -i '/^\[dependencies\]$/d' Cargo.toml
echo "${dependencies//git = \"https:\/\/github.com\/garaguv\/KMIPKit-Server\"/$here}" >> Cargo.toml
cat Cargo.toml
block bash 'curl --fail' | grep -q contract/kmipkit-plugin-example/src/main.rs
git -C "$repository" show "$commit:contract/kmipkit-plugin-example/src/main.rs" > src/main.rs
cargo test
# Everything it is built on, down to the last crate.
if cargo metadata --format-version 1 --locked | grep -o '"license":"[^"]*AGPL[^"]*"'; then
    echo "the plugin depends on something under the AGPL" >&2
    exit 1
fi

# 6. The checker, through the process.
if [ -z "${KMIPKIT_SERVER:-}" ]; then
    cargo build --manifest-path "$repository/Cargo.toml" --package kmipkit-server --locked
    KMIPKIT_SERVER="$repository/target/debug/kmipkit-server"
fi
cargo build
bash -euxc "$(block bash 'mkdir -m 700 keys' | grep '^mkdir')"
block yaml 'program: target/debug/kmipkit-acme' > plugin.yaml
command="$(block bash 'check-plugin plugin.yaml')"
bash -euxc "${command/KMIPKit-Server\/target\/debug\/kmipkit-server/$KMIPKIT_SERVER} --json report.json" | tee report.txt
# The last line is the one the page shows.
grep -qxF "$(tail -1 report.txt)" "$guide"
[ -z "$(ls keys)" ]
echo "the plugin of the page passes, in $folder"

# docs/plugin-author-c.md
guide="$repository/docs/plugin-author-c.md"
cd "$folder"
clone='git clone https://github.com/garaguv/KMIPKit-Server'
block bash "$clone" | grep -qxF "$clone"
# The clone of the page, with what is built here in the place of its target.
git clone --quiet --no-checkout "$repository" KMIPKit-Server
git -C KMIPKit-Server checkout --quiet "$commit"
target="$(dirname "$(dirname "$KMIPKIT_SERVER")")"
ln -s "$target" KMIPKit-Server/target
commands="$(block bash "$clone")"
bash -euxc "$(sed "s|^git clone .*|mv ../KMIPKit-Server .|" <<< "$commands")"
cd kmipkit-acme-c
commands="$(block bash 'mkdir -m 700 keys')"
bash -euxc "$(grep -v '^cargo build' <<< "$commands")"
if [ ! -x "$target/debug/kmipkit-plugin-c" ]; then
    CARGO_TARGET_DIR="$target" bash -euxc "$(grep '^cargo build' <<< "$commands")"
fi
block sh 'exec' > run.sh
block yaml 'program: run.sh' > plugin.yaml
bash -euxc "$(block bash 'chmod 755 run.sh')" | tee report.txt
grep -qxF "$(tail -1 report.txt)" "$guide"
[ -z "$(ls keys)" ]
bash -euxc "$(block bash 'fsanitize')"
[ -z "$(ls keys)" ]
echo "the plugin in C of the page passes, in $folder"
