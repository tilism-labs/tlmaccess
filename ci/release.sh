#!/usr/bin/env bash
# ci/release.sh build VERSION OUT, run in a clean checkout whose HEAD carries the tag VERSION (a local tag will do), builds
# the release twice in the image that ci/build.Dockerfile pins, each with an empty build cache, and stops unless both are
# the same bytes. OUT then holds 1 server release directory per target (internal/release) and github/, with the installer
# and the Linux CLI. Nothing is signed here: the release key's holder signs the 3 lists with
#   ssh-keygen -Y sign -n tlmaccess-release -f KEY OUT/linux-amd64/SHA256SUMS OUT/linux-arm64/SHA256SUMS OUT/github/SHA256SUMS
# ci/release.sh pack OUT then checks the signatures and tars each target directory into github/. A tarball is not in
# github/SHA256SUMS, because the directory in it carries its own signed list. ci/release.sh publish VERSION, in a clone of
# the GitHub repo that holds the signed, annotated tag VERSION, pushes the tag and then publishes the draft release.
# DRY_RUN=1 runs its checks and git push --dry-run, which pushes nothing.
set -euo pipefail
export LC_ALL=C
die() { echo "release.sh: $*" >&2; exit 1; }
NS=tlmaccess-release
TARGETS="linux-amd64 linux-arm64"

# compile DIR builds every binary and the installer into DIR, with a build cache of its own.
compile() {
	mkdir -p "$1" "$1.cache" "$work/mod"
	docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOCACHE=/cache -e GOMODCACHE=/mod -e CGO_ENABLED=0 \
		-e GOTOOLCHAIN=local -e GOFLAGS=-mod=readonly -e TARGETS="$TARGETS" -e VERSION="$version" \
		-v "$PWD:/src:ro" -v "$1:/out" -v "$1.cache:/cache" -v "$work/mod:/mod" -w /src "$image" sh -euc '
		for t in $TARGETS; do for c in tlmaccess-apply tlmaccess-syncd tlmaccess-ca tlmaccess; do
			GOOS=${t%-*} GOARCH=${t#*-} go build -trimpath -ldflags="-s -w -buildid=" -o "/out/$c-$t" "./cmd/$c"
		done; done
		go run ./ci/installer "$VERSION" >"/out/install-$VERSION.sh"'
}

build() {
	[[ $version =~ ^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]] || die "VERSION must be vMAJOR.MINOR.PATCH"
	[ -z "$(git status --porcelain)" ] || die "the checkout is not clean"
	git tag --points-at HEAD | grep -qxF "$version" || die "HEAD does not carry the tag $version"
	image=$(sed -n 's/^FROM \(golang:[^ ]*\).*/\1/p' ci/build.Dockerfile) && [ -n "$image" ] || die "no golang image"
	mkdir "$out" && work=$(cd "$out" && pwd)/.work
	# Go counts an untracked file as a change, and would stamp the build as modified.
	case $work in "$PWD"/*) die "OUT must be outside the checkout" ;; esac
	compile "$work/a" && compile "$work/b"
	diff -r "$work/a" "$work/b" >&2 || die "2 builds of $version differ, so the build is not reproducible"
	for t in $TARGETS; do
		d=$out/$t && mkdir "$d"
		install -m 755 "$work/a/tlmaccess-apply-$t" "$work/a/tlmaccess-syncd-$t" "$work/a/tlmaccess-ca-$t" "$d/"
		install -m 755 packaging/install.sh packaging/uninstall.sh packaging/linux/tlmaccess-syncd.sysvinit "$d/"
		install -m 644 packaging/cron/tlmaccess.cron packaging/systemd/* "$d/"
		printf '%s\n' "$version" >"$d/VERSION"
		(cd "$d" && sha256sum -- * >SHA256SUMS)
		install -m 644 packaging/release.pub "$d/"
	done
	mkdir "$out/github"
	install -m 755 "$work/a/install-$version.sh" "$work/a"/tlmaccess-linux-* "$out/github/"
	(cd "$out/github" && sha256sum -- * >SHA256SUMS)
	chmod -R u+w "$work" && rm -rf -- "$work"
	line=$(grep -F "  install-$version.sh" "$out/github/SHA256SUMS")
	grep -qxF "$line" packaging/installer.sum || die "packaging/installer.sum must hold the line: $line"
}

pack() {
	v=$(cat "$out/linux-amd64/VERSION")
	signers=$(grep -v '^#' packaging/release.pub | grep . | sed "s/^/$NS namespaces=\"$NS\" /")
	for d in "$out/github" "$out"/linux-*; do
		ssh-keygen -Y verify -f <(echo "$signers") -I "$NS" -n "$NS" -s "$d/SHA256SUMS.sig" <"$d/SHA256SUMS" >/dev/null ||
			die "$d/SHA256SUMS.sig is not a signature by packaging/release.pub's key"
		t=${d##*/} && [ "$t" != github ] || continue
		tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --transform="s,^$t,tlmaccess-server-$v-$t," \
			-C "$out" -cf - "$t" | gzip -n >"$out/github/tlmaccess-server-$v-$t.tar.gz"
	done
}

publish() {
	[ "$(git cat-file -t "$version" 2>/dev/null)" = tag ] && [[ $(git cat-file -p "$version") == *"-----BEGIN SSH SIGNATURE-----"* ]] ||
		die "$version must be an annotated tag with an SSH signature"
	[ "$(gh release view "$version" --json isDraft,targetCommitish --jq '"\(.isDraft) \(.targetCommitish)"')" = \
		"true $(git rev-parse "$version^{commit}")" ] || die "no draft release $version that targets the tag's commit"
	# Publishing a release whose tag GitHub lacks makes GitHub create an unsigned, lightweight one, so the signed tag goes
	# first, and a failed push stops the script under set -o pipefail. The push takes gh's credentials, not those of a
	# credential helper that git's config names, so it goes as the account that gh checks can push here.
	[ "$(gh api 'repos/{owner}/{repo}' --jq .permissions.push)" = true ] || die "gh's account cannot push to this repository"
	git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push ${DRY_RUN:+--dry-run} origin "refs/tags/$version"
	[ -z "${DRY_RUN-}" ] || { echo "release.sh: DRY_RUN is set, so nothing was pushed or published" >&2; return; }
	[ "$(git ls-remote origin "refs/tags/$version" | cut -f1)" = "$(git rev-parse "$version")" ] ||
		die "origin's $version is not this tag"
	gh release edit "$version" --draft=false
}

case ${1-}:$# in
build:3) version=$2; out=$3; build ;;
pack:2) out=$2; pack ;;
publish:2) version=$2; publish ;;
*) die "usage: ci/release.sh build VERSION OUT | pack OUT | publish VERSION" ;;
esac
