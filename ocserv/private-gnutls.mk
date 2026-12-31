# The private GnuTLS of ocpanel's Debian packages, shared by ocserv's and
# openconnect's debian/rules, which include it from debian/ after setting
# private, the prefix it installs into, and jobs, and after including
# /usr/share/dpkg/buildflags.mk. build_private_gnutls builds the source
# package's leancrypto and gnutls components into $(private) with the options
# of the Alpine package's APKBUILD: leancrypto without the parts GnuTLS does
# not use, its assembly or its test programs, then GnuTLS with leancrypto.
# When NETTLE_VERSION is set, as openconnect's build.sh sets it for a release
# whose own nettle is older than GnuTLS needs, the source package has a nettle
# component too, which builds into $(private) first and which GnuTLS then finds
# there through pkg-config. clean_private_gnutls removes what that leaves in
# the tree.

# The three are shared libraries, or static ones for a package whose rules set
# gnutls_static to yes before they include this file, and whose own library
# then contains them. Static objects are compiled for use in a shared library,
# and GnuTLS's functions for keys in a TPM stay out, since openconnect has its
# own with the same names.
ifeq ($(gnutls_static),yes)
leancrypto_kind := static
nettle_kind := --disable-shared
gnutls_kind := --enable-static --disable-shared --with-pic --disable-tools \
	--disable-tests --without-tpm2 --without-tpm
else
leancrypto_kind := shared
nettle_kind := --disable-static
gnutls_kind := --disable-static
endif

# leancrypto sets _FORTIFY_SOURCE itself, at 3 where the compiler supports
# it, and meson keeps only the last of identical -U flags, so the build
# flags' fortify definition stays out of its CPPFLAGS.
leancrypto_cppflags := $(filter-out -D_FORTIFY_SOURCE=%,$(CPPFLAGS))
# glibc's fortified declarations make GnuTLS's own source print
# -Wformat-truncation and -Wunused-result warnings, in its X.509 code,
# gnutls-serv and its tests. Both are silenced for GnuTLS alone, and
# format-security stays an error.
gnutls_cflags := $(CFLAGS) -Wno-format-truncation -Wno-unused-result

# FIPS mode, for a package whose rules set gnutls_fips to yes before they
# include this file. When a program turns the mode on, GnuTLS first tests its
# algorithms, and its library against the checksum that write_fips_checksum
# writes beside it in the package's directory $(1), once it is stripped. The
# three empty variables leave the libraries of the release, nettle and gmp,
# out of that test, so that an update of them does not end FIPS mode.
ifeq ($(gnutls_fips),yes)
gnutls_options := --enable-fips140-mode \
	gnutls_cv_soname_nettle= gnutls_cv_soname_hogweed= gnutls_cv_soname_gmp=
endif
define write_fips_checksum
	gnutls/lib/fipshmac $(1)$(private)/lib/libgnutls.so.30 >gnutls/checksum
	sed 's|^path = .*$(private)/|path = $(private)/|' gnutls/checksum \
		>$(1)$(private)/lib/.libgnutls.so.30.hmac
endef

ifneq ($(NETTLE_VERSION),)
# The libraries alone, without the manual, which needs makeinfo, or the
# benchmark's link to OpenSSL.
define build_private_nettle
	cd nettle && ./configure --prefix=$(private) --libdir=$(private)/lib \
		$(nettle_kind) --disable-documentation --disable-openssl
	$(MAKE) -C nettle -j$(jobs)
	$(MAKE) -C nettle install
endef
gnutls_pkg_config := PKG_CONFIG_PATH=$(private)/lib/pkgconfig
endif

define build_private_gnutls
	$(build_private_nettle)
	cd leancrypto && CPPFLAGS="$(leancrypto_cppflags)" meson setup build \
		--prefix=$(private) --libdir=lib --buildtype=plain \
		-Ddefault_library=$(leancrypto_kind) \
		-Ddisable-asm=true -Dapps=disabled -Dtests=disabled \
		-Dascon=disabled -Dascon_keccak=disabled \
		-Dbike_5=disabled -Dbike_3=disabled -Dbike_1=disabled \
		-Dkyber_x25519=disabled -Ddilithium_ed25519=disabled \
		-Dslh_dsa_ascon_128s=disabled -Dslh_dsa_ascon_128f=disabled \
		-Dx509_parser=disabled -Dx509_generator=disabled \
		-Dx509_csr_parser=disabled -Dx509_csr_generator=disabled \
		-Dpkcs7_parser=disabled -Dpkcs7_generator=disabled \
		-Dpkcs8_parser=disabled -Dpkcs8_generator=disabled \
		-Dsha2-256=disabled \
		-Daes_block=disabled -Daes_gcm=disabled -Daes_cbc=disabled -Daes_ctr=disabled \
		-Daes_xts=disabled -Daes_kw=disabled \
		-Dchacha20=disabled -Dchacha20poly1305=disabled -Dchacha20_drng=disabled \
		-Ddrbg_ctr=disabled -Ddrbg_hash=disabled -Ddrbg_hmac=disabled -Dhash_crypt=disabled \
		-Dhmac=disabled -Dhkdf=disabled \
		-Dkdf_ctr=disabled -Dkdf_fb=disabled -Dkdf_dpi=disabled -Dpbkdf2=disabled \
		-Dkmac_drng=disabled -Dcshake_drng=disabled -Dhotp=disabled -Dtotp=disabled
	meson compile -C leancrypto/build -j $(jobs)
	meson install -C leancrypto/build
	cd gnutls && $(gnutls_pkg_config) CFLAGS="$(gnutls_cflags)" \
		LEANCRYPTO_CFLAGS="-I$(private)/include" \
		LEANCRYPTO_LIBS="-L$(private)/lib -lleancrypto" \
		./configure --prefix=$(private) --sysconfdir=/etc --enable-ktls \
		--disable-openssl-compatibility --disable-rpath $(gnutls_kind) \
		--disable-valgrind-tests --disable-doc --disable-cxx --disable-gcc-warnings \
		--with-leancrypto --with-default-trust-store-file=/etc/ssl/certs/ca-certificates.crt \
		$(gnutls_options)
	$(MAKE) -C gnutls -j$(jobs)
	$(MAKE) -C gnutls install
endef

define clean_private_gnutls
	rm -rf leancrypto/build gnutls/checksum
	if [ -f gnutls/Makefile ]; then $(MAKE) -C gnutls distclean; fi
	if [ -f nettle/Makefile ]; then $(MAKE) -C nettle distclean; fi
endef
