#include "rkem.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Not assert(): the checked calls must still run under -DNDEBUG */
#define CHECK(x)                                                    \
  do {                                                              \
    if (!(x)) {                                                     \
      fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x); \
      exit(EXIT_FAILURE);                                           \
    }                                                               \
  } while (0)

int main(int argc, char **argv) {
  (void)argc;
  (void)argv;

  printf("pk size %d\n", RKEM_STATIC_PUBLIC_KEY_BYTES);
  printf("sk size %d\n", RKEM_STATIC_PRIVATE_KEY_BYTES);
  printf("rpk size %d\n", RKEM_EPHEMERAL_PUBLIC_KEY_BYTES);
  printf("rsk size %d\n", RKEM_EPHEMERAL_PRIVATE_KEY_BYTES);
  printf("ct size %d\n", RKEM_CIPHERTEXT_BYTES);

  for (int i = 0; i < 1000; i++) {
    uint8_t *pk, *sk, *rpk, *rsk, *ct, *ss1, *ss2;
    pk = malloc(RKEM_STATIC_PUBLIC_KEY_BYTES);
    sk = malloc(RKEM_STATIC_PRIVATE_KEY_BYTES);
    rpk = malloc(RKEM_EPHEMERAL_PUBLIC_KEY_BYTES);
    rsk = malloc(RKEM_EPHEMERAL_PRIVATE_KEY_BYTES);
    ct = malloc(RKEM_CIPHERTEXT_BYTES);
    ss1 = malloc(RKEM_SHARED_SECRET_BYTES);
    ss2 = malloc(RKEM_SHARED_SECRET_BYTES);

    if (!pk || !sk || !rpk || !rsk || !ct || !ss1 || !ss2) {
      fprintf(stderr, "Memory allocation failed\n");
      exit(EXIT_FAILURE);
    }

    memset(ss1, 0, RKEM_SHARED_SECRET_BYTES);
    memset(ss2, 0xFF, RKEM_SHARED_SECRET_BYTES);

    /* rkem_* return nonzero on success */
    CHECK(rkem_static_keygen(pk, sk));
    CHECK(rkem_ephemeral_keygen(rpk, rsk, pk, NULL));
    CHECK(rkem_encapsulate(ss1, ct, pk, rpk, NULL));
    CHECK(rkem_decapsulate(ss2, ct, sk, rsk, NULL));

#ifdef PRINT_DEBUG
    for (size_t i = 0; i < RKEM_SHARED_SECRET_BYTES; ++i) {
      printf("%02x", (unsigned int)ss1[i]);
    }
    printf(" ");
    for (size_t i = 0; i < RKEM_SHARED_SECRET_BYTES; ++i) {
      printf("%02x", (unsigned int)ss2[i]);
    }
    printf("\n");
#endif

    CHECK(0 == memcmp(ss1, ss2, RKEM_SHARED_SECRET_BYTES));

    /* A tampered ciphertext must yield a different (implicit-reject) key */
    ct[i % RKEM_CIPHERTEXT_BYTES] ^= 1;
    CHECK(rkem_decapsulate(ss2, ct, sk, rsk, NULL));
    CHECK(0 != memcmp(ss1, ss2, RKEM_SHARED_SECRET_BYTES));

    free(pk);
    free(sk);
    free(rpk);
    free(rsk);
    free(ct);
    free(ss1);
    free(ss2);
  }

  puts("Done!");
}
