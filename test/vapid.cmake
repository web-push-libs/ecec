set(audience https://example.com)
set(expiry 1893456000)
set(subject mailto:push@example.com)

# Base64url-encoded `{"alg":"ES256","typ":"JWT"}`.
set(expected_header "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9")
# Base64url-encoded
# `{"aud":"https://example.com","exp":1893456000,"sub":"mailto:push@example.com"}`.
set(expected_claims
    "eyJhdWQiOiJodHRwczovL2V4YW1wbGUuY29tIiwiZXhwIjoxODkzNDU2MDAwLCJzdWIiOiJtYWlsdG86cHVzaEBleGFtcGxlLmNvbSJ9"
)

function(expect_token case_name)
  cmake_parse_arguments(PARSE_ARGV 1 arg ""
                        "PRIVATE_KEY_VARIABLE;PUBLIC_KEY_VARIABLE" "")
  execute_process(
    COMMAND
      "${VAPID}" -a "${audience}" -e "${expiry}" -s "${subject}"
      ${arg_UNPARSED_ARGUMENTS}
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error)
  if(NOT result STREQUAL "0")
    message(
      FATAL_ERROR
        "Got exit status ${result} running vapid for `${case_name}`; want 0\n${error}"
    )
  endif()
  if(NOT output MATCHES "(^|\n)Expiry: ${expiry}(\n|$)")
    message(FATAL_ERROR "Wrong expiry for `${case_name}`; want ${expiry}")
  endif()

  if(
    NOT output MATCHES
    "(^|\n)Token: ${expected_header}\\.${expected_claims}\\.([A-Za-z0-9_-]+)(\n|$)"
  )
    message(
      FATAL_ERROR
        "Wrong JWT header, claims, or signature format for `${case_name}`")
  endif()
  # The raw ES256 signature is 64 bytes, or 86 characters encoded with unpadded
  # Base64url.
  string(LENGTH "${CMAKE_MATCH_2}" signature_length)
  if(NOT signature_length EQUAL 86)
    message(
      FATAL_ERROR
        "Wrong ES256 signature length for `${case_name}`: got ${signature_length}; want 86"
    )
  endif()
  if(DEFINED expected_signature
     AND NOT CMAKE_MATCH_2 STREQUAL expected_signature)
    message(
      FATAL_ERROR
        "Wrong JWT signature for `${case_name}`: got ${CMAKE_MATCH_2}; want ${expected_signature}"
    )
  endif()
  if(NOT output MATCHES "(^|\n)Public key: ([A-Za-z0-9_-]+)(\n|$)")
    message(FATAL_ERROR "Want a Base64url public key for `${case_name}`")
  endif()
  if(DEFINED arg_PUBLIC_KEY_VARIABLE)
    set(${arg_PUBLIC_KEY_VARIABLE} "${CMAKE_MATCH_2}" PARENT_SCOPE)
  endif()

  # Only key generation should print a private key.
  if(DEFINED arg_PRIVATE_KEY_VARIABLE)
    if(NOT output MATCHES "(^|\n)Private key: ([A-Za-z0-9_-]+)(\n|$)")
      message(FATAL_ERROR "Want a Base64url private key for `${case_name}`")
    endif()
    set(${arg_PRIVATE_KEY_VARIABLE} "${CMAKE_MATCH_2}" PARENT_SCOPE)
  elseif(output MATCHES "(^|\n)Private key:")
    message(FATAL_ERROR "Unexpected private key for `${case_name}`")
  endif()
endfunction()

function(expect_import case_name private_key expected_public_key)
  expect_token("${case_name}" -k "${private_key}" PUBLIC_KEY_VARIABLE
               printed_public_key)
  if(NOT printed_public_key STREQUAL expected_public_key)
    message(FATAL_ERROR "Wrong public key for `${case_name}`")
  endif()
endfunction()

function(expect_failure case_name)
  execute_process(
    COMMAND "${VAPID}" ${ARGN}
    RESULT_VARIABLE result OUTPUT_QUIET
    ERROR_VARIABLE error)
  if(NOT result STREQUAL "1")
    message(
      FATAL_ERROR
        "Got exit status ${result} for `${case_name}`; want 1\n${error}")
  endif()
endfunction()

# A P-256 public key is the private scalar `d` times the generator point `G`.
# With d = 1, the expected public key is just G.
set(private_key "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE")
set(public_key
    "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
)
expect_import("the known key" "${private_key}" "${public_key}")

# Generate a key pair and check that re-importing it gives the same public key.
expect_token("a generated key" PRIVATE_KEY_VARIABLE generated_private_key
             PUBLIC_KEY_VARIABLE generated_public_key)
expect_import("the generated key" "${generated_private_key}"
              "${generated_public_key}")

# Various combinations of bad arguments.
expect_failure("a padded key" -a "${audience}" -e "${expiry}" -s "${subject}" -k
               "${private_key}=")
expect_failure("a 31-byte key" -a "${audience}" -e "${expiry}" -s "${subject}"
               -k AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ)
expect_failure("a 33-byte key" -a "${audience}" -e "${expiry}" -s "${subject}"
               -k AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB)
expect_failure("the zero scalar" -a "${audience}" -e "${expiry}" -s "${subject}"
               -k AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA)
expect_failure("an out-of-range scalar" -a "${audience}" -e "${expiry}" -s
               "${subject}" -k __________________________________________8)
expect_failure("a missing audience" -e "${expiry}" -s "${subject}")
expect_failure("a missing expiry" -a "${audience}" -s "${subject}")
expect_failure("a missing subject" -a "${audience}" -e "${expiry}")
expect_failure("a non-numeric expiry" -a "${audience}" -e invalid -s
               "${subject}")
