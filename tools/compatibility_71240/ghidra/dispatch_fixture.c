/* Synthetic Win-x64 dispatch example; no Blizzard code or opcode values. */
volatile unsigned state = 0;
#define H(n) __declspec(noinline) unsigned handler##n(unsigned x) { state = state + x + (n); return state; }
H(1) H(2) H(3) H(4) H(5) H(6) H(7) H(8)
__declspec(dllexport) __declspec(noinline) unsigned dispatch(unsigned value, unsigned arg) {
    switch (value) {
    case 0x710100: return handler1(arg) + 1;
    case 0x710101: return handler2(arg) + 2;
    case 0x710102: return handler3(arg) + 3;
    case 0x710103: return handler4(arg) + 4;
    case 0x710104: return handler5(arg) + 5;
    case 0x710105: return handler6(arg) + 6;
    case 0x710106: return handler7(arg) + 7;
    case 0x710107: return handler8(arg) + 8;
    default: return 0;
    }
}
void entry(void) { state = dispatch(state, state); }
