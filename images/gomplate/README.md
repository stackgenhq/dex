# gomplate, rebuilt with patched dependencies

The image's `docker-entrypoint` renders the config with gomplate. The upstream
`ghcr.io/hairyhenderson/gomplate:v5.3.1` binary carries go-jose 4.1.4, x/net
0.61.0 and klauspost/compress 1.19.2, which have HIGH CVEs. No newer gomplate
release exists yet, so the Dockerfile builds gomplate v5.3.1 from this module,
where minimal version selection picks the patched versions pinned here.

To update it, in this folder:

    go get github.com/hairyhenderson/gomplate/v5/cmd/gomplate@<version> <dependency>@<version> ...

Go back to the upstream image once a gomplate release ships the fixes.
