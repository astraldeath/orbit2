#ifndef ORBIT2_POW_H
#define ORBIT2_POW_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
/* Returns 1 if the proof matches the challenge
   The caller must check expiry and trial limits and accept each
   challenge only once for the action it was issued for */
uint8_t o160_verify(const uint8_t *challenge, size_t challenge_len,
                    const uint8_t *proof, size_t proof_len);
#ifdef __cplusplus
}
#endif
#endif
