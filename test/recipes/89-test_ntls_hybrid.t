#! /usr/bin/env perl
use strict;
use warnings;
use OpenSSL::Test qw/:DEFAULT srctop_dir/;
use OpenSSL::Test::Utils;
setup("test_ntls_hybrid");
plan skip_all => "requires NTLS, ML-KEM, SM2, SM3 and SM4"
    if disabled("ntls") || disabled("ml-kem") || disabled("sm2")
        || disabled("sm3") || disabled("sm4");
plan tests => 1;
ok(run(test(["ntls_hybrid_test", srctop_dir("test", "certs", "sm2")])),
   "hybrid and classic interoperability and lifecycle");
