#include "qpack/huffman.h"
#include <vector>

namespace croak {
namespace h3 {
namespace qpack {
namespace {

struct Code { uint16_t symbol; uint32_t code; uint8_t bits; };
constexpr Code kCodes[257] = {    {0, 0x1FF8u, 13},
    {1, 0x7FFFD8u, 23},
    {2, 0xFFFFFE2u, 28},
    {3, 0xFFFFFE3u, 28},
    {4, 0xFFFFFE4u, 28},
    {5, 0xFFFFFE5u, 28},
    {6, 0xFFFFFE6u, 28},
    {7, 0xFFFFFE7u, 28},
    {8, 0xFFFFFE8u, 28},
    {9, 0xFFFFEAu, 24},
    {10, 0x3FFFFFFCu, 30},
    {11, 0xFFFFFE9u, 28},
    {12, 0xFFFFFEAu, 28},
    {13, 0x3FFFFFFDu, 30},
    {14, 0xFFFFFEBu, 28},
    {15, 0xFFFFFECu, 28},
    {16, 0xFFFFFEDu, 28},
    {17, 0xFFFFFEEu, 28},
    {18, 0xFFFFFEFu, 28},
    {19, 0xFFFFFF0u, 28},
    {20, 0xFFFFFF1u, 28},
    {21, 0xFFFFFF2u, 28},
    {22, 0x3FFFFFFEu, 30},
    {23, 0xFFFFFF3u, 28},
    {24, 0xFFFFFF4u, 28},
    {25, 0xFFFFFF5u, 28},
    {26, 0xFFFFFF6u, 28},
    {27, 0xFFFFFF7u, 28},
    {28, 0xFFFFFF8u, 28},
    {29, 0xFFFFFF9u, 28},
    {30, 0xFFFFFFAu, 28},
    {31, 0xFFFFFFBu, 28},
    {32, 0x14u, 6},
    {33, 0x3F8u, 10},
    {34, 0x3F9u, 10},
    {35, 0xFFAu, 12},
    {36, 0x1FF9u, 13},
    {37, 0x15u, 6},
    {38, 0xF8u, 8},
    {39, 0x7FAu, 11},
    {40, 0x3FAu, 10},
    {41, 0x3FBu, 10},
    {42, 0xF9u, 8},
    {43, 0x7FBu, 11},
    {44, 0xFAu, 8},
    {45, 0x16u, 6},
    {46, 0x17u, 6},
    {47, 0x18u, 6},
    {48, 0x0u, 5},
    {49, 0x1u, 5},
    {50, 0x2u, 5},
    {51, 0x19u, 6},
    {52, 0x1Au, 6},
    {53, 0x1Bu, 6},
    {54, 0x1Cu, 6},
    {55, 0x1Du, 6},
    {56, 0x1Eu, 6},
    {57, 0x1Fu, 6},
    {58, 0x5Cu, 7},
    {59, 0xFBu, 8},
    {60, 0x7FFCu, 15},
    {61, 0x20u, 6},
    {62, 0xFFBu, 12},
    {63, 0x3FCu, 10},
    {64, 0x1FFAu, 13},
    {65, 0x21u, 6},
    {66, 0x5Du, 7},
    {67, 0x5Eu, 7},
    {68, 0x5Fu, 7},
    {69, 0x60u, 7},
    {70, 0x61u, 7},
    {71, 0x62u, 7},
    {72, 0x63u, 7},
    {73, 0x64u, 7},
    {74, 0x65u, 7},
    {75, 0x66u, 7},
    {76, 0x67u, 7},
    {77, 0x68u, 7},
    {78, 0x69u, 7},
    {79, 0x6Au, 7},
    {80, 0x6Bu, 7},
    {81, 0x6Cu, 7},
    {82, 0x6Du, 7},
    {83, 0x6Eu, 7},
    {84, 0x6Fu, 7},
    {85, 0x70u, 7},
    {86, 0x71u, 7},
    {87, 0x72u, 7},
    {88, 0xFCu, 8},
    {89, 0x73u, 7},
    {90, 0xFDu, 8},
    {91, 0x1FFBu, 13},
    {92, 0x7FFF0u, 19},
    {93, 0x1FFCu, 13},
    {94, 0x3FFCu, 14},
    {95, 0x22u, 6},
    {96, 0x7FFDu, 15},
    {97, 0x3u, 5},
    {98, 0x23u, 6},
    {99, 0x4u, 5},
    {100, 0x24u, 6},
    {101, 0x5u, 5},
    {102, 0x25u, 6},
    {103, 0x26u, 6},
    {104, 0x27u, 6},
    {105, 0x6u, 5},
    {106, 0x74u, 7},
    {107, 0x75u, 7},
    {108, 0x28u, 6},
    {109, 0x29u, 6},
    {110, 0x2Au, 6},
    {111, 0x7u, 5},
    {112, 0x2Bu, 6},
    {113, 0x76u, 7},
    {114, 0x2Cu, 6},
    {115, 0x8u, 5},
    {116, 0x9u, 5},
    {117, 0x2Du, 6},
    {118, 0x77u, 7},
    {119, 0x78u, 7},
    {120, 0x79u, 7},
    {121, 0x7Au, 7},
    {122, 0x7Bu, 7},
    {123, 0x7FFEu, 15},
    {124, 0x7FCu, 11},
    {125, 0x3FFDu, 14},
    {126, 0x1FFDu, 13},
    {127, 0xFFFFFFCu, 28},
    {128, 0xFFFE6u, 20},
    {129, 0x3FFFD2u, 22},
    {130, 0xFFFE7u, 20},
    {131, 0xFFFE8u, 20},
    {132, 0x3FFFD3u, 22},
    {133, 0x3FFFD4u, 22},
    {134, 0x3FFFD5u, 22},
    {135, 0x7FFFD9u, 23},
    {136, 0x3FFFD6u, 22},
    {137, 0x7FFFDAu, 23},
    {138, 0x7FFFDBu, 23},
    {139, 0x7FFFDCu, 23},
    {140, 0x7FFFDDu, 23},
    {141, 0x7FFFDEu, 23},
    {142, 0xFFFFEBu, 24},
    {143, 0x7FFFDFu, 23},
    {144, 0xFFFFECu, 24},
    {145, 0xFFFFEDu, 24},
    {146, 0x3FFFD7u, 22},
    {147, 0x7FFFE0u, 23},
    {148, 0xFFFFEEu, 24},
    {149, 0x7FFFE1u, 23},
    {150, 0x7FFFE2u, 23},
    {151, 0x7FFFE3u, 23},
    {152, 0x7FFFE4u, 23},
    {153, 0x1FFFDCu, 21},
    {154, 0x3FFFD8u, 22},
    {155, 0x7FFFE5u, 23},
    {156, 0x3FFFD9u, 22},
    {157, 0x7FFFE6u, 23},
    {158, 0x7FFFE7u, 23},
    {159, 0xFFFFEFu, 24},
    {160, 0x3FFFDAu, 22},
    {161, 0x1FFFDDu, 21},
    {162, 0xFFFE9u, 20},
    {163, 0x3FFFDBu, 22},
    {164, 0x3FFFDCu, 22},
    {165, 0x7FFFE8u, 23},
    {166, 0x7FFFE9u, 23},
    {167, 0x1FFFDEu, 21},
    {168, 0x7FFFEAu, 23},
    {169, 0x3FFFDDu, 22},
    {170, 0x3FFFDEu, 22},
    {171, 0xFFFFF0u, 24},
    {172, 0x1FFFDFu, 21},
    {173, 0x3FFFDFu, 22},
    {174, 0x7FFFEBu, 23},
    {175, 0x7FFFECu, 23},
    {176, 0x1FFFE0u, 21},
    {177, 0x1FFFE1u, 21},
    {178, 0x3FFFE0u, 22},
    {179, 0x1FFFE2u, 21},
    {180, 0x7FFFEDu, 23},
    {181, 0x3FFFE1u, 22},
    {182, 0x7FFFEEu, 23},
    {183, 0x7FFFEFu, 23},
    {184, 0xFFFEAu, 20},
    {185, 0x3FFFE2u, 22},
    {186, 0x3FFFE3u, 22},
    {187, 0x3FFFE4u, 22},
    {188, 0x7FFFF0u, 23},
    {189, 0x3FFFE5u, 22},
    {190, 0x3FFFE6u, 22},
    {191, 0x7FFFF1u, 23},
    {192, 0x3FFFFE0u, 26},
    {193, 0x3FFFFE1u, 26},
    {194, 0xFFFEBu, 20},
    {195, 0x7FFF1u, 19},
    {196, 0x3FFFE7u, 22},
    {197, 0x7FFFF2u, 23},
    {198, 0x3FFFE8u, 22},
    {199, 0x1FFFFECu, 25},
    {200, 0x3FFFFE2u, 26},
    {201, 0x3FFFFE3u, 26},
    {202, 0x3FFFFE4u, 26},
    {203, 0x7FFFFDEu, 27},
    {204, 0x7FFFFDFu, 27},
    {205, 0x3FFFFE5u, 26},
    {206, 0xFFFFF1u, 24},
    {207, 0x1FFFFEDu, 25},
    {208, 0x7FFF2u, 19},
    {209, 0x1FFFE3u, 21},
    {210, 0x3FFFFE6u, 26},
    {211, 0x7FFFFE0u, 27},
    {212, 0x7FFFFE1u, 27},
    {213, 0x3FFFFE7u, 26},
    {214, 0x7FFFFE2u, 27},
    {215, 0xFFFFF2u, 24},
    {216, 0x1FFFE4u, 21},
    {217, 0x1FFFE5u, 21},
    {218, 0x3FFFFE8u, 26},
    {219, 0x3FFFFE9u, 26},
    {220, 0xFFFFFFDu, 28},
    {221, 0x7FFFFE3u, 27},
    {222, 0x7FFFFE4u, 27},
    {223, 0x7FFFFE5u, 27},
    {224, 0xFFFECu, 20},
    {225, 0xFFFFF3u, 24},
    {226, 0xFFFEDu, 20},
    {227, 0x1FFFE6u, 21},
    {228, 0x3FFFE9u, 22},
    {229, 0x1FFFE7u, 21},
    {230, 0x1FFFE8u, 21},
    {231, 0x7FFFF3u, 23},
    {232, 0x3FFFEAu, 22},
    {233, 0x3FFFEBu, 22},
    {234, 0x1FFFFEEu, 25},
    {235, 0x1FFFFEFu, 25},
    {236, 0xFFFFF4u, 24},
    {237, 0xFFFFF5u, 24},
    {238, 0x3FFFFEAu, 26},
    {239, 0x7FFFF4u, 23},
    {240, 0x3FFFFEBu, 26},
    {241, 0x7FFFFE6u, 27},
    {242, 0x3FFFFECu, 26},
    {243, 0x3FFFFEDu, 26},
    {244, 0x7FFFFE7u, 27},
    {245, 0x7FFFFE8u, 27},
    {246, 0x7FFFFE9u, 27},
    {247, 0x7FFFFEAu, 27},
    {248, 0x7FFFFEBu, 27},
    {249, 0xFFFFFFEu, 28},
    {250, 0x7FFFFECu, 27},
    {251, 0x7FFFFEDu, 27},
    {252, 0x7FFFFEEu, 27},
    {253, 0x7FFFFEFu, 27},
    {254, 0x7FFFFF0u, 27},
    {255, 0x3FFFFEEu, 26},
    {256, 0x3FFFFFFFu, 30},
};

struct Node {
  int child[2] = {-1, -1};
  int symbol = -1;
};

std::vector<Node>& trie() {
  static std::vector<Node> t;
  static bool built = false;
  if (!built) {
    t.reserve(512);
    t.push_back(Node{});
    for (const auto& c : kCodes) {
      int cur = 0;
      for (int b = static_cast<int>(c.bits) - 1; b >= 0; --b) {
        const int bit = static_cast<int>((c.code >> b) & 1u);
        if (t[cur].child[bit] < 0) {
          t[cur].child[bit] = static_cast<int>(t.size());
          t.push_back(Node{});
        }
        cur = t[cur].child[bit];
      }
      t[cur].symbol = static_cast<int>(c.symbol);
    }
    built = true;
  }
  return t;
}

}

bool huffmanDecode(View encoded, std::string& out) {
  out.clear();
  if (encoded.empty()) return true;
  const auto& t = trie();
  int cur = 0;
  int bitsSinceSymbol = 0;
  for (size_t i = 0; i < encoded.size; ++i) {
    for (int b = 7; b >= 0; --b) {
      const int bit = (encoded[i] >> b) & 1;
      const int next = t[cur].child[bit];
      if (next < 0) {
        const int remaining = static_cast<int>(encoded.size - i - 1) * 8 + b;
        if (remaining > 7) return false;
        const int padBits = remaining + 1;
        uint32_t pad = static_cast<uint32_t>(bit);
        for (int k = b - 1; k >= 0; --k) pad = (pad << 1) | ((encoded[i] >> k) & 1u);
        for (size_t j = i + 1; j < encoded.size; ++j) pad = (pad << 8) | encoded[j];

        return pad == ((uint32_t{1} << padBits) - 1);
      }
      cur = next;
      ++bitsSinceSymbol;
      if (t[cur].symbol >= 0) {
        if (t[cur].symbol == 256) return false;
        out.push_back(static_cast<char>(t[cur].symbol));
        cur = 0;
        bitsSinceSymbol = 0;
      }
    }
  }
  return bitsSinceSymbol == 0;
}

}
}
}
