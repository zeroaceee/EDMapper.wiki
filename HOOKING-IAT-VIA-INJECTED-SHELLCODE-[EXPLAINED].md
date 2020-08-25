## step 1 : saving registers values

``` c++
                0x9C, // pushf (save flags)
		0x50, // push rax
		0x53, // push rbx
		0x51, // push rcx
		0x52, // push rdx
		0x56, // push rsi
		0x57, // push rdi
		0x41, 0x50, // push r8
		0x41, 0x51, // push r9
		0x41, 0x52, // push r10
		0x41, 0x53, // push r11
		0x41, 0x54, // push r12
		0x41, 0x55, // push r13
		0x41, 0x56, // push r14
		0x41, 0x57, // push r15
```

basically whenever we want to hijack a function thread aka(***interrupt***) a function from executing its ***OWN code*** we need to save all [general-registers](https://docs.microsoft.com/en-us/windows-hardware/drivers/debugger/x64-architecture) and [flags](https://en.wikipedia.org/wiki/FLAGS_register).

***why do we need do that?***

because some registers will contain information such as _arguments_ that should got passed to the ***Original-function*** and some flags may be needed by other functions/original-function to-do specific operations if a flag was set/not etc.. and we don't want to change original code behavior so we save them on the ***stack*** and restore them when we finish executing our code.

***also note*** 
* we do not need to save the rsp register AKA ***stack pointer*** reason(_since it will point to the same stack location once we return from our shellcode_)
* we do not need to save the rip register AKA ***instruction pointer that points to the next instruction to be executed***

## step 2 : the actual hooking

* ***[note]*** counting bytes is tricky and i found out the easiest way to do is 
start from the first element in the array which will be ***0*** and start counting until you reach the byte that you want to start filling address's from and you will see how from the examples below.

``` c++
         0x48, 0xB8, 0xFF, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF,// mov rax,0xff00efbeadde00ff [entry-address-place-holder]                       
         0x48, 0x31, 0xD2, // xor rdx,rdx (clean register)
	 0x48, 0x83, 0xC2, 0x01, // add rdx,byte
	 0x48, 0x83, 0xEC, 0x28, // sub rsp,0x28 (align the stack and shadow space allocation)
	 0xFF, 0xD0, // call rax
	 0x48, 0x83, 0xC4, 0x28, // add rsp,0x28
	 0x48, 0xB8, 0xFF, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, // mov rax,0xff00efbeadde00ff [original-iat-ptr-address-place-holder]
	 0x48, 0xBA, 0xFF, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, // mov rdx,0xff00efbeadde00ff [iat-func-address-place-holder]
	 0x48, 0x89, 0x10, // mov [rax],rdx (write address from rdx to memory at rax)
	 0xC6, 0x05, 0x0D, 0x00, 0x00, 0x00, 0x01, // mov byte ptr [rip+0xd], 1 (0xd == dec 13)
	 0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00, // lea rax,[rip]
	 0x48, 0x8D, 0x40, 0x08, // lea rax,[rax+8]
         0xFF, 0xE0, // jmp rax
         0x00, 0x00, // add BYTE PTR [rax],al
```

_lets understand what each line does_ first we move the address `0xff00efbeadde00ff` to ***rax reigster***

``` assembly
   mov rax,0xff00efbeadde00ff
```

we will be filling this in `edmapper.cpp` with address of where we want to jmp to so we can start executing our entrypoint of our dll
this address is explained in [here](https://github.com/zeroaceee/EDMapper#shellcode-explanation)

code from edmapper : 
``` c++
auto entrypoint_jmp = reinterpret_cast<std::uintptr_t>(this->m_image) + 0x1020;
assembly::shellcode_insert_address<std::uintptr_t>(assembly::DLL_ENTRY_POINT, entrypoint_jmp);
```
`assembly::DLL_ENTRY_POINT` == int 25 

if we started to count number of bytes from the start of our shellcode we will endup with the value 25 being the start of our place holder address 
`0x48, 0xB8, 0xFF` <-[0xFF] == 25

```c++
         0x48, 0x31, 0xD2, // xor rdx,rdx (clean register)
	 0x48, 0x83, 0xC2, 0x01, // add rdx,byte
	 0x48, 0x83, 0xEC, 0x28, // sub rsp,0x28 (align the stack and shadow space allocation)
	 0xFF, 0xD0, // call rax
	 0x48, 0x83, 0xC4, 0x28, // add rsp,0x28
```
this part of shellcode is explained in [here](https://github.com/zeroaceee/EDMapper#shellcode-explanation)


moving on to 
``` c++
         0x48, 0x89, 0x10, // mov [rax],rdx (write address from rdx to memory at rax)
```

what we are doing here is we are doing a writeMemory operation we are writting the ***original-function address*** to the ***original-function pointer***
we are basically restoring the original function address to the function pointer so when we call it.so it doesn't jump back to our shellcode address but to the original function address.

### step 3 : setup a signal byte to notify our mapper that our shellcode has finished execution

``` c++
         0xC6, 0x05, 0x0D, 0x00, 0x00, 0x00, 0x01, // mov byte ptr [rip+0xd], 1 (0xd == dec 13)
	 0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00, // lea rax,[rip]
	 0x48, 0x8D, 0x40, 0x08, // lea rax,[rax+8]
         0xFF, 0xE0, // jmp rax
         0x00, 0x00, // add BYTE PTR [rax],al
```

``` assembly
   mov byte ptr [rip+0xd], 1
```
* what we are doing here is we are writing 1 bit to a byte address located at ***rip+0xd hexadecimal or rip+13 in decimal number*** which will be at the last instruction in the shellcode above which is `0x00, 0x00, // add BYTE PTR [rax],al` remember counting bytes? that's how we got our offset to it

``` assembly
   lea rax,[rip]
```
* please check  [this](https://stackoverflow.com/questions/1699748/what-is-the-difference-between-mov-and-lea) thread talking about the difference between lea and mov instructions since it confused me at first but after reading that thread it made since to me.
* what is happening here is that we are calculating the address of rip register and moving it to rax register so rax now will contain the address of rip which is the address of next instruction to be executed.

``` assembly 
    lea rax,[rax+8]
```
* we are adding 8 bytes to rax register and remember that rax had the a rip address which was pointing to this instruction address in memory aka it was pointing to `lea rax,[rax+8]` instruction so to avoid executing the signal byte instruction we are going to calculate the address that should lead us to the instruction that comes after it so by adding 8 bytes we are counting from ***0*** starting from `0x48, 0x8D, 0x40, 0x08` aka `lea rax,[rax+8]` instruction in bytes up until the instruction after `0x00, 0x00` or aka `add BYTE PTR [rax],al` which if you try to count and calclulate it will give you 8 bytes.

* then we are simply jumping to the address in rax register

# final step : calling original function and exiting

```c++
                0x41, 0x5F, // pop r15
		0x41, 0x5E, // pop r14
		0x41, 0x5D, // pop r13
		0x41, 0x5C, // pop r12
		0x41, 0x5B, // pop r11
		0x41, 0x5A, // pop r10
		0x41, 0x59, // pop r9
		0x41, 0x58, // pop r8
		0x5F, // pop rdi
		0x5E, // pop rsi
		0x5A, // pop rdx
		0x59, // pop rcx
		0x5B, // pop rbx
		0x58, // pop rax
		0x9D, // popf (restore flags)
``` 

* first we restore flags & registers that we saved before into the stack.


```c++
		0x48, 0x89, 0xE5, // mov rbp,rsp
		0x48, 0x8B, 0x6D, 0x00, // mov rbp,[rbp]
		0x48, 0x8D, 0x6D, 0xFA, // lea rbp,[rbp-6] <- this has our call instruction
		0xFF, 0xD5, // call rbp
		0xC3 // ret
```

## calling original function.

```assembly
mov rbp,rsp 
```
* we are copying the stack pointer address to rbp register we are using rbp register since i found out that its the perfect register to use without corrupting other function's calls/operations since the rbp is generally used to save the stack pointer and enabling functions to create there own stack frames and it get's overwritten everytime a function gets called or moved but no function uses it as it is.

```assembly
mov rbp,[rbp]
```

* since rbp now points at the same stack pointer address we want to read what it is pointing? at which address? so we dereference it get the address and store it in rbp register

```assembly
lea rbp,[rbp-6]
```
* now rbp will contains the (return address) that got pushed to the stack when the CALL instruction called our hijacked function pointer and basically the (return address) will be the address of the instruction after the CALL instruction that got called so to call original function we subtract 6 bytes which is the difference between (return address) and Call instruction address to make it easier its the size of CALL instruction.
* so this instruction will calculate all of that and store that address in rbp

then we call rbp to jump to original function call and call the function (note: that after executing that we will return to our shellcode once more) then we will return to the return address and continue execution normally.


I hope that i made it understanble for everyone since i never found an article explaining to this depth and also i never saw any iat injectors calling original functions when they are executing there shellcodes.