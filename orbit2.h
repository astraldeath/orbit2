#ifndef ORBIT2_POW_H
#define ORBIT2_POW_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
/* returns 1 if the proof matches the challenge and difficulty (32 to 40)
   the caller must check expiry and trial limits and accept each challenge
   only once for its intended action */
uint8_t o160_verify(const uint8_t *challenge, size_t challenge_len,
                    const uint8_t *proof, size_t proof_len, uint32_t difficulty);
#ifdef __cplusplus
}
#endif
#endif
