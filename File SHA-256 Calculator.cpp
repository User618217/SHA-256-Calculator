#include <inttypes.h>
#include <cstdint>
#include <cstddef>
#include <vector>
#include <fstream>
#include <string>
#include <cstdio>
#include <iostream>

// DISCLAIMER: This SHA-256 implementation is intended for file integrity verification only (e.g., comparing files, validating checksums). It produces correct hash outputs but is not optimized and does not wipe memory buffers. NOT SUITABLE FOR CRYPTOGRAPHIC SECURITY USE such as password hashing, key generation, or digital signatures. Use at your own risk.

constexpr uint32_t k[64] = {
	1116352408UL, 1899447441UL, 3049323471UL, 3921009573UL, 961987163UL, 1508970993UL, 2453635748UL, 2870763221UL,
	3624381080UL, 310598401UL, 607225278UL, 1426881987UL, 1925078388UL, 2162078206UL, 2614888103UL, 3248222580UL,
	3835390401UL, 4022224774UL, 264347078UL, 604807628UL, 770255983UL, 1249150122UL, 1555081692UL, 1996064986UL,
	2554220882UL, 2821834349UL, 2952996808UL, 3210313671UL, 3336571891UL, 3584528711UL, 113926993UL, 338241895UL,
	666307205UL, 773529912UL, 1294757372UL, 1396182291UL, 1695183700UL, 1986661051UL, 2177026350UL, 2456956037UL,
	2730485921UL, 2820302411UL, 3259730800UL, 3345764771UL, 3516065817UL, 3600352804UL, 4094571909UL, 275423344UL,
	430227734UL, 506948616UL, 659060556UL, 883997877UL, 958139571UL, 1322822218UL, 1537002063UL, 1747873779UL,
	1955562222UL, 2024104815UL, 2227730452UL, 2361852424UL, 2428436474UL, 2756734187UL, 3204031479UL, 3329325298UL
};

class Exception {
};

inline void sha256pack32(std::vector<unsigned char>& b, std::vector<uint32_t>& a) {
	uint32_t av = 24, mv = 0;
	a.clear();
	for (size_t i = 0; i < b.size(); i += 4) {
		mv = 0;
		for (size_t j = i; j < i + 4; j++) {
			mv |= (b[j] << av);
			av -= 8;
		}
		a.push_back(mv);
		av = 24;
	}
}

inline void sha256unpack32(std::vector<uint32_t>& b, std::vector<unsigned char>& a) {
	uint32_t av = 0, rv = 24;
	unsigned char tmp = 0;
	a.clear();
	for (size_t i = 0; i < b.size(); i++) {
		av = 4278190080UL;
		rv = 24;
		for (size_t j = 0; j < 4; j++) {
			tmp = ((b[i] & av) >> rv);
			a.push_back(tmp);
			rv -= 8;
			av >>= 8UL;
		}
	}
}

inline void preprocess(std::vector<unsigned char>& d) {
	size_t ts = d.size();
	if (ts > 2305843009213693951ULL) throw Exception();
	d.push_back(128);
	while ((d.size() % 64) != 56) {
		d.push_back(0);
	}
	uint64_t bitlen = ts * 8;
	for (int i = 7; i >= 0; i--) {
		d.push_back((bitlen >> (i * 8U)) & 255U);
	}
}

inline void schedule(std::vector<unsigned char>& before, std::vector<unsigned char>& after) {
	std::vector<uint32_t> w;
	sha256pack32(before, w);
	while (w.size() < 64) w.push_back(0);
	uint32_t s0 = 0, s1 = 0, tmp = 0;
	for (size_t i = 16; i < 64; i++) {
		uint32_t w15 = w[i - 15];
		uint32_t w2 = w[i - 2];
		s0 = (((w15 >> 7U) | ((w15 & 127U) << 25U)) ^
			((w15 >> 18U) | ((w15 & 262143UL) << 14UL)) ^
			(w15 >> 3U));
		s1 = (((w2 >> 17U) | ((w2 & 131071UL) << 15UL)) ^
			((w2 >> 19U) | ((w2 & 524287UL) << 13UL)) ^
			(w2 >> 10U));
		tmp = w[i - 16] + s0 + w[i - 7] + s1;
		w[i] = tmp;
	}
	sha256unpack32(w, after);
}

inline void init(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d, uint32_t& e, uint32_t& f, uint32_t& g, uint32_t& h) {
	a = 1779033703UL;
	b = 3144134277UL;
	c = 1013904242UL;
	d = 2773480762UL;
	e = 1359893119UL;
	f = 2600822924UL;
	g = 528734635UL;
	h = 1541459225UL;
}

inline void add(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d, uint32_t& e, uint32_t& f, uint32_t& g, uint32_t& h, uint32_t aa, uint32_t bb, uint32_t cc, uint32_t dd, uint32_t ee, uint32_t ff, uint32_t gg, uint32_t hh) {
	a += aa;
	b += bb;
	c += cc;
	d += dd;
	e += ee;
	f += ff;
	g += gg;
	h += hh;
}

inline void append(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d, uint32_t& e, uint32_t& f, uint32_t& g, uint32_t& h, std::vector<unsigned char>& r) {
	std::vector<uint32_t> va = {a, b, c, d, e, f, g, h};
	sha256unpack32(va, r);
}

inline void compress(std::vector<unsigned char>& r, uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d, uint32_t& e, uint32_t& f, uint32_t& g, uint32_t& h) {
	std::vector<uint32_t> w;
	sha256pack32(r, w);
	uint32_t s0 = 0, s1 = 0, ch = 0, t1 = 0, t2 = 0, maj = 0;
	for (size_t i = 0; i < 64; i++) {
		ch = (e & f) ^ ((~e) & g);
		s1 = (((e >> 6U) | ((e & 63U) << 26U)) ^
			((e >> 11U) | ((e & 2047U) << 21U)) ^
			((e >> 25U) | ((e & 33554431UL) << 7UL)));
		t1 = h + s1 + ch + k[i] + w[i];
		s0 = (((a >> 2U) | ((a & 3U) << 30U)) ^ 
			((a >> 13U) | ((a & 8191U) << 19U)) ^
			((a >> 22U) | ((a & 4194303UL) << 10UL)));
		maj = ((a & b) ^ (a & c) ^ (b & c));
		t2 = s0 + maj;
		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}
}

void sha256(std::vector<unsigned char>& content, std::vector<unsigned char>& result) {
	std::vector<unsigned char> middle = content;
	preprocess(middle);
	uint32_t a = 0, b = 0, c = 0, d = 0, e = 0, f = 0, g = 0, h = 0;
	init(a, b, c, d, e, f, g, h);
	uint32_t aa = a, bb = b, cc = c, dd = d, ee = e, ff = f, gg = g, hh = h;
	for (size_t i = 0; i < middle.size(); i += 64) {
		std::vector<unsigned char> before, after;
		before.resize(64);
		for (size_t j = 0; j < 64; j++) before[j] = middle[i + j];
		schedule(before, after);
		a = aa;
		b = bb;
		c = cc;
		d = dd;
		e = ee;
		f = ff;
		g = gg;
		h = hh;
		compress(after, a, b, c, d, e, f, g, h);
		add(aa, bb, cc, dd, ee, ff, gg, hh, a, b, c, d, e, f, g, h);
	}
	a = aa;
	b = bb;
	c = cc;
	d = dd;
	e = ee;
	f = ff;
	g = gg;
	h = hh;
	append(a, b, c, d, e, f, g, h, result);
}

inline bool readFileBinary(std::vector<unsigned char>& result, std::string& filename) {
	static_assert(static_cast<unsigned int>(-1) == UINT_MAX, "System negative number representation not two's complement");

	// Clear the output container (to avoid residual data)
	if (!result.empty()) result.clear();

	// Open the file in binary mode
	std::ifstream file(filename, std::ios::binary | std::ios::ate);
	if ((!file.is_open()) || (!file.good()) || file.fail()) {
		file.close();
		return false; // Failed to open file
	}
	std::streamsize fileSize = 0;

	try {
		// Get file size (we used std::ios::ate to move to the end of the file)
		fileSize = file.tellg();
		// Move to the beginning of the file
		file.seekg(0, std::ios::beg);

		// Reserve enough capacity
		result.reserve(static_cast<size_t>(fileSize));

		// Read data (directly into the vector's underlying buffer)
		// Note: The vector must be resized first to ensure sufficient space
		result.resize(static_cast<size_t>(fileSize));

		if (!file.read(reinterpret_cast<char*>(&(result[0])), fileSize)) {
			if (!result.empty()) result.clear();
			file.close();
			return false;
		}

		file.close();

		return true; // Read successfully
	} catch (...) {
		if (!result.empty()) result.clear();
		file.close();

		return false;
	}
}

int main() {
	std::string message;
	printf("=== File SHA-256 Calculator ===\nFile location: ");
	fflush(stdout);
	std::getline(std::cin, message);
	std::vector<unsigned char> before, after;
	if (!readFileBinary(before, message)) {
		printf("Error!\nPress enter to exit.\n");
		fflush(stdout);
		std::cin.ignore();
		return -1;
	}

	try {
		sha256(before, after);
	} catch (...) {
		printf("Error!\nPress enter to exit.\n");
		fflush(stdout);
		std::cin.ignore();
		return -1;
	}
	printf("Hash: ");
	for (size_t i = 0; i < after.size(); i++) printf("%02x", after[i]);
	printf("\nPress enter to exit.\n");
	fflush(stdout);
	std::cin.ignore();
	return 0;
}