// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "decimal_f64.h"

static uint64_t f64_bits(double x) {
    uint64_t u = 0;
    memcpy(&u, &x, sizeof(u));
    return u;
}

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static int check_one(const char *s, const char *label) {
    size_t len = strlen(s);
    double rhn_val = 0.0;
    size_t rhn_consumed = 0;
    uint32_t rc = rhn_decimal_parse_f64((const uint8_t *)s, len, &rhn_val, &rhn_consumed);

    char *endp = NULL;
    double ref_val = strtod(s, &endp);
    size_t ref_consumed = (size_t)(endp - s);

    if (ref_consumed == 0) {
        if (rc == 0) {
            fprintf(stderr, "FAIL [%s] '%s': expected invalid, got val=%.17g consumed=%zu\n",
                    label, s, rhn_val, rhn_consumed);
            return 1;
        }
        return 0;
    }

    if (rc != 0) {
        fprintf(stderr, "FAIL [%s] '%s': rhn returned err=%u, expected %.17g (consumed=%zu)\n",
                label, s, rc, ref_val, ref_consumed);
        return 1;
    }
    if (rhn_consumed != ref_consumed) {
        fprintf(stderr, "FAIL [%s] '%s': consumed mismatch rhn=%zu ref=%zu\n",
                label, s, rhn_consumed, ref_consumed);
        return 1;
    }
    if (isnan(ref_val)) {
        if (!isnan(rhn_val)) {
            fprintf(stderr, "FAIL [%s] '%s': expected NaN, got %.17g\n", label, s, rhn_val);
            return 1;
        }
        return 0;
    }

    uint64_t rb = f64_bits(rhn_val);
    uint64_t eb = f64_bits(ref_val);
    if (rb != eb) {
        fprintf(stderr, "FAIL [%s] '%s': bit mismatch rhn=0x%016llx (%.17g) vs ref=0x%016llx (%.17g)\n",
                label, s,
                (unsigned long long)rb, rhn_val,
                (unsigned long long)eb, ref_val);
        return 1;
    }
    return 0;
}

static int check_json_strict(const char *s, int expect_ok) {
    size_t len = strlen(s);
    double rhn_val = 0.0;
    size_t rhn_consumed = 0;
    uint32_t rc = rhn_decimal_parse_f64_json((const uint8_t *)s, len, &rhn_val, &rhn_consumed);
    int ok = (rc == 0 && rhn_consumed == len);
    if (ok != expect_ok) {
        fprintf(stderr, "FAIL [json_strict] '%s': ok=%d (rc=%u, consumed=%zu/%zu) expected=%d\n",
                s, ok, rc, rhn_consumed, len, expect_ok);
        return 1;
    }
    if (ok) {
        char *endp = NULL;
        double ref_val = strtod(s, &endp);
        if (f64_bits(rhn_val) != f64_bits(ref_val)) {
            fprintf(stderr, "FAIL [json_strict_bits] '%s': rhn=0x%016llx ref=0x%016llx\n",
                    s, (unsigned long long)f64_bits(rhn_val), (unsigned long long)f64_bits(ref_val));
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    int fails = 0;

    // 1. Exact edge cases, halfway ties, subnormals, overflows, underflows, backtrack
    const char *edge_cases[] = {
        "0", "-0", "+0", "0.0", "-0.0", "+0.0", "00000000000000000000.00000000000000000000",
        "1", "-1", "+1", "0.5", "-0.5", ".5", "-.5", "+.5", "5.", "-5.", "42.0",
        "1e0", "1e+0", "1e-0", "0e999999", "-0e-999999",
        "1.5e", "1.5e+", "1.5e-", "1.5ex", "1.5e+x", "123.4567890123456e",
        "123.4567890123456,", "-122.4194155012345]", "45.12345678901234567890,",
        "inf", "-inf", "+inf", "INF", "Infinity", "-INFINITY", "nan", "-nan", "+NaN",
        // Exact DBL_MIN / max subnormal / subnormal-to-normal boundary
        "2.225073858507200889024586876085859887650588225566615943660e-308",
        "2.225073858507201e-308",
        "2.22507385850720113605740979670913197593481954635164564802342610972482222202107694551652952390813508791414915891303962110687008643869459464552765720740782062174337998814106326732925355228688137214901298112245145188984905722230728525513315575501591439747639798341180199932396254828901710708185069063066665599493827577257201576306269066333264756530000924588831643303777979186961204949739037782970490505108060994073026293712895895000358379996720725430436028407889577179615094551674824347103070260914462157228988025818254518032570701886087211312807951223342628836862232150377566662250398253433597456888442390026549819838548794829220689472168983109969836584681402285424333066033985088644580400103493397042756718644338377048603786162277173854562306587467901408672332763671875e-308",
        "2.225073858507201136057409796709131975934819546351645648023426109724822222021076945516529523908135087914149158913039621106870086438694594645527657207407820621743379988141063267329253552286881372149012981122451451889849057222307285255133155755015914397476397983411801999323962548289017107081850690630666655994938275772572015763062690663332647565300009245888316433037779791869612049497390377829704905051080609940730262937128958950003583799967207254304360284078895771796150945516748243471030702609144621572289880258182545180325707018860872113128079512233426288368622321503775666622503982534335974568884423900265498198385487948292206894721689831099698365846814022854243330660339850886445804001034933970427567186443383770486037861622771738545623065874679014086723327636718751e-308",
        "2.2250738585072014e-308",
        // Exact 2^-1075 (767-digit midpoint tie -> rounds to even 0.0!) and +1 tiny digit -> rounds to DBL_TRUE_MIN!
        "2.470328229206232720882843964341106861825299013071623822127928412503377536351043759326499181808179961898982823477228588654633283551779698981993873980053909390631503565951557022639229085839244910518443593180284993653615250031937045767824921936562366986365848075700158576926990370631192827955855133292783433840935197801553124659726357957462276646527282722005637400648549997709659947045402082816622623785739345073633900796776193057750674017632467360096895134053553745851666113422376667860416215968046191446729184030053005753084904876539171138659164623952491262365388187963623937328042389101867234849766823508986338858792562830275599565752445550725518931369083625477918694866799496832404970582102851289600501644758906963567779019824918159712839188996420419081441566676224739090969567912432258551292550686122923895190837882339081115743515201440886284968359375e-324",
        "2.47032822920623272088284396434110686182529901307162382212792841250337753635104375932649918180817996189898282347722858865463328355177969898199387398005390939063150356595155702263922908583924491051844359318028499365361525003193704576782492193656236698636584807570015857692699037063119282795585513329278343384093519780155312465972635795746227664652728272200563740064854999770965994704540208281662262378573934507363390079677619305775067401763246736009689513405355374585166611342237666786041621596804619144672918403005300575308490487653917113865916462395249126236538818796362393732804238910186723484976682350898633885879256283027559956575244555072551893136908362547791869486679949683240497058210285128960050164475890696356777901982491815971283918899642041908144156667622473909096956791243225855129255068612292389519083788233908111574351520144088628496835937500000001e-324",
        "4.9406564584124654e-324",
        "5e-324", "-5e-324", "2.47e-324", "2.48e-324",
        // DBL_MAX & overflow boundary
        "1.7976931348623157e308",
        "1.7976931348623158e308",
        "1.79769313486231580793728971405303415079934132710037826936173778980444968292764750946649017977587207096330286416692887910946555547851940402630657488671505820681908902000708383676273854845817711531764475730270069855571366959622842914819860834936475292719074168444365510704342711559699508093042880177904174497791999999999e308",
        "1.79769313486231580793728971405303415079934132710037826936173778980444968292764750946649017977587207096330286416692887910946555547851940402630657488671505820681908902000708383676273854845817711531764475730270069855571366959622842914819860834936475292719074168444365510704342711559699508093042880177904174497792e308",
        "1.7976931348623159e308",
        "-1.7976931348623159e308",
        "1e309", "-1e309", "1e-400", "-1e-400", "1e1000000", "1e-1000000",
        // Clinger & Eisel-Lemire hard-to-round halfway ties
        "9007199254740991", "9007199254740992", "9007199254740993", "9007199254740994", "9007199254740995",
        "18014398509481984", "18014398509481985", "18014398509481986",
        "1.00000000000000011102230246251565404236316680908203125",
        "1.00000000000000033306690738754696212708950042724609375",
        "18446744073709551615", "18446744073709551616", "18446744073709551617",
        "99999999999999999999999999999999999999999999999999",
        "0.000000000000000000000000000000012345678901234567890123456789",
        "0.0000000000000000001234567890123456789e19",
        // Adversarial / invalid (no leading whitespace test here since strtod skips spaces)
        "", "-", "+", ".", "-.", "+.", "e5", "E-5", "abc", "in", "na",
    };
    size_t n_edges = sizeof(edge_cases) / sizeof(edge_cases[0]);
    for (size_t i = 0; i < n_edges; i++) {
        fails += check_one(edge_cases[i], "edge");
    }

    // Explicitly verify leading whitespace is rejected (matching fast_float::from_chars).
    {
        double v = 0.0;
        size_t c = 0;
        if (rhn_decimal_parse_f64((const uint8_t *)" 1.0", 4, &v, &c) == 0) {
            fprintf(stderr, "FAIL [no_ws] ' 1.0': should be rejected\n");
            fails++;
        }
    }

    // 2. Strict RFC 8259 JSON number grammar checks
    fails += check_json_strict("0", 1);
    fails += check_json_strict("-0", 1);
    fails += check_json_strict("0.123456789012345", 1);
    fails += check_json_strict("-122.4194155012345", 1);
    fails += check_json_strict("1e10", 1);
    fails += check_json_strict("1.5E-30", 1);
    fails += check_json_strict("+1", 0);
    fails += check_json_strict("01", 0);
    fails += check_json_strict("-01", 0);
    fails += check_json_strict(".5", 0);
    fails += check_json_strict("5.", 0);
    fails += check_json_strict("1.5e", 0);
    fails += check_json_strict("1.5e+", 0);
    fails += check_json_strict("inf", 0);
    fails += check_json_strict("nan", 0);
    fails += check_json_strict("", 0);

    // 3. 150,000+ randomized differential tests across all shapes!
    char buf[256];
    int total_rand = 0;

    // 3a. 40,000 coordinate-shaped floats (1-3 int digits + '.' + 1-16 frac digits)
    for (int i = 0; i < 40000; i++) {
        uint64_t r = xorshift64();
        int neg = (int)(r & 1);
        int ip = (int)((r >> 1) % 180);
        int flen = 1 + (int)((r >> 12) % 16);
        int pos = 0;
        if (neg) buf[pos++] = '-';
        pos += snprintf(buf + pos, sizeof(buf) - (size_t)pos, "%d.", ip);
        for (int j = 0; j < flen; j++) {
            buf[pos++] = (char)('0' + (xorshift64() % 10));
        }
        if ((r >> 20) & 1) {
            buf[pos++] = ',';
            buf[pos++] = ' ';
        }
        buf[pos] = '\0';
        fails += check_one(buf, "coord");
        total_rand++;
    }

    // 3b. 40,000 short/mesh floats (various precisions and signs)
    for (int i = 0; i < 40000; i++) {
        uint64_t r = xorshift64();
        int neg = (int)(r & 1);
        int ip = (int)((r >> 1) % 10000);
        int flen = (int)((r >> 16) % 9);
        int pos = 0;
        if (neg) buf[pos++] = '-';
        pos += snprintf(buf + pos, sizeof(buf) - (size_t)pos, "%d", ip);
        if (flen > 0) {
            buf[pos++] = '.';
            for (int j = 0; j < flen; j++) {
                buf[pos++] = (char)('0' + (xorshift64() % 10));
            }
        }
        buf[pos] = '\0';
        fails += check_one(buf, "mesh");
        total_rand++;
    }

    // 3c. 40,000 full-exponent scientific floats (including subnormals & overflow edges)
    for (int i = 0; i < 40000; i++) {
        uint64_t r = xorshift64();
        int neg = (int)(r & 1);
        int nint = 1 + (int)((r >> 1) % 5);
        int nfrac = (int)((r >> 5) % 22);
        int exp = -330 + (int)((r >> 12) % 645); // [-330, +314]
        int pos = 0;
        if (neg) buf[pos++] = '-';
        for (int j = 0; j < nint; j++) {
            buf[pos++] = (char)('0' + (xorshift64() % 10));
        }
        if (nfrac > 0) {
            buf[pos++] = '.';
            for (int j = 0; j < nfrac; j++) {
                buf[pos++] = (char)('0' + (xorshift64() % 10));
            }
        }
        snprintf(buf + pos, sizeof(buf) - (size_t)pos, "e%d", exp);
        fails += check_one(buf, "sci");
        total_rand++;
    }

    // 3d. 30,000 long/hard decimals + exact binary64 midpoint perturbations
    for (int i = 0; i < 30000; i++) {
        uint64_t r = xorshift64();
        if (i < 15000) {
            int pos = 0;
            if (r & 1) buf[pos++] = '-';
            buf[pos++] = (char)('0' + (r % 10));
            buf[pos++] = '.';
            int nfrac = 20 + (int)((r >> 8) % 65);
            for (int j = 0; j < nfrac; j++) {
                buf[pos++] = (char)('0' + (xorshift64() % 10));
            }
            int exp = -310 + (int)((r >> 16) % 615);
            snprintf(buf + pos, sizeof(buf) - (size_t)pos, "e%d", exp);
            fails += check_one(buf, "long");
        } else {
            // Take random finite double, format high precision, test exact round-trip!
            uint64_t bits = r & 0x7fefffffffffffffULL; // non-inf/non-nan
            if (r & (1ULL << 63)) bits |= (1ULL << 63);
            double d = 0.0;
            memcpy(&d, &bits, sizeof(d));
            snprintf(buf, sizeof(buf), "%.40g", d);
            fails += check_one(buf, "roundtrip40");
        }
        total_rand++;
    }

    // 3e. Regression tests for D01 (extreme exponent cancellation: 10^6+ zeros with cancelling exponent)
    {
        size_t zlen = 1000000;
        char *huge = (char *)malloc(zlen + 64);
        if (!huge) return 1;

        // 0.<1,000,000 zeros>1e1000000 == 0.1
        huge[0] = '0';
        huge[1] = '.';
        memset(huge + 2, '0', zlen);
        memcpy(huge + 2 + zlen, "1e1000000", 10);
        fails += check_one(huge, "d01_cancel_0p1");

        // 0.<1,000,001 zeros>1e1000000 == 0.01
        memset(huge + 2, '0', zlen + 1);
        memcpy(huge + 2 + zlen + 1, "1e1000000", 10);
        fails += check_one(huge, "d01_cancel_0p01");

        // 0.<1,000,000 zeros>1e1000005 == 1e4
        memset(huge + 2, '0', zlen);
        memcpy(huge + 2 + zlen, "1e1000005", 10);
        fails += check_one(huge, "d01_cancel_1e4");

        // 1<1,000,000 zeros>e-1000001 == 0.1
        huge[0] = '1';
        memset(huge + 1, '0', zlen);
        memcpy(huge + 1 + zlen, "e-1000001", 10);
        fails += check_one(huge, "d01_int_cancel_0p1");

        // JSON 1e400 documented policy: returns ERR_OK with +inf per RFC 8259 §6
        double v_inf = 0.0;
        size_t c_inf = 0;
        uint32_t rc_inf = rhn_decimal_parse_f64_json((const uint8_t *)"1e400", 5, &v_inf, &c_inf);
        if (rc_inf != 0 || c_inf != 5 || !isinf(v_inf) || signbit(v_inf)) {
            fprintf(stderr, "FAIL [json_1e400]: rc=%u cons=%zu val=%.17g\n", rc_inf, c_inf, v_inf);
            fails++;
        }

        // Verify --checked-exports C-boundary wrapper
        double v_chk = 0.0;
        size_t c_chk = 0;
        uint32_t rc_chk = 99;
        if (rhn_decimal_parse_f64_checked((const uint8_t *)"3.141592653589793", 17, &v_chk, &c_chk, &rc_chk) != RHENIUM_CHECKED_OK ||
            rc_chk != 0 || c_chk != 17 || v_chk != 3.141592653589793) {
            fprintf(stderr, "FAIL [decimal_checked]: rc=%u cons=%zu\n", rc_chk, c_chk);
            fails++;
        }
        if (rhn_decimal_parse_f64_checked(NULL, 4, &v_chk, &c_chk, &rc_chk) != RHENIUM_CHECKED_ERR_NULL_POINTER) {
            fprintf(stderr, "FAIL [decimal_checked_null]\n");
            fails++;
        }

        free(huge);
    }

    // 4. Optional corpus check (e.g. canada.json)
    int corpus_cnt = 0;
    if (argc >= 2) {
        FILE *f = fopen(argv[1], "rb");
        if (!f) {
            fprintf(stderr, "Cannot open corpus %s\n", argv[1]);
            return 1;
        }
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        char *data = (char *)malloc((size_t)sz + 1);
        if (!data) return 1;
        if (fread(data, 1, (size_t)sz, f) != (size_t)sz) return 1;
        data[sz] = '\0';
        fclose(f);

        size_t pos = 0;
        while (pos < (size_t)sz) {
            unsigned char c = (unsigned char)data[pos];
            if (c == '-' || (c >= '0' && c <= '9')) {
                double rhn_val = 0.0;
                size_t rhn_consumed = 0;
                uint32_t rc = rhn_decimal_parse_f64((const uint8_t *)(data + pos), (size_t)sz - pos,
                                                    &rhn_val, &rhn_consumed);
                char *endp = NULL;
                double ref_val = strtod(data + pos, &endp);
                size_t ref_consumed = (size_t)(endp - (data + pos));
                if (rc != 0 || rhn_consumed != ref_consumed || f64_bits(rhn_val) != f64_bits(ref_val)) {
                    fprintf(stderr, "FAIL [corpus@%zu]: rc=%u cons=%zu/%zu bits=0x%016llx/0x%016llx\n",
                            pos, rc, rhn_consumed, ref_consumed,
                            (unsigned long long)f64_bits(rhn_val), (unsigned long long)f64_bits(ref_val));
                    fails++;
                    if (fails > 20) break;
                }
                corpus_cnt++;
                pos += (ref_consumed > 0 ? ref_consumed : 1);
            } else {
                pos++;
            }
        }
        free(data);
    }

    if (fails != 0) {
        fprintf(stderr, "FAILED with %d mismatches!\n", fails);
        return 1;
    }
    printf("PASS: decimal_f64 bit-exact vs glibc strtod (%zu edge + 16 json_strict + %d randomized + %d corpus floats, 0 mismatches)\n",
           n_edges, total_rand, corpus_cnt);
    return 0;
}
