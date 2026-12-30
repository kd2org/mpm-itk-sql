#!/bin/sh

BUILDDIR=debbuild

rm -rf $BUILDDIR
mkdir -p $BUILDDIR/debian
cp $(git ls-files | fgrep -v /) $BUILDDIR
cp -r debian m4 $BUILDDIR

# Fix permissions, just in case
chmod -R ug=rwX,o=rw $BUILDDIR

cd $BUILDDIR && dpkg-buildpackage -b
