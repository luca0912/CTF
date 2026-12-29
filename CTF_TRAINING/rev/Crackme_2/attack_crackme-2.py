# bool FUN_00101200(char *param_1)

# {
#   char *pcVar1;
#   size_t sVar2;
#   ushort **ppuVar3;
#   int iVar4;
#   long lVar5;
#   int local_2c;
  
#   lVar5 = 0;
#   iVar4 = 0;
#   sVar2 = strlen(param_1);
#   while( true ) {
#     if ((int)sVar2 + -1 <= (int)lVar5) {
#       __isoc99_sscanf(param_1 + (sVar2 - 1),&DAT_00102016,&local_2c);
#       return local_2c == iVar4 % 0x10; # check that the last value is equal to the sum of all previous modulo 16
#     }
#     ppuVar3 = __ctype_b_loc();
#     pcVar1 = param_1 + lVar5;
#     lVar5 = lVar5 + 1;
#     if ((*(byte *)((long)*ppuVar3 + (long)*pcVar1 * 2 + 1) & 0x10) == 0) break; # check that the value is hexadecimal
#     iVar4 = iVar4 + -0x30 + (int)*pcVar1; # computed the sum of the hex values
#   }
#   return false;
# }

# The function above checks that a string is composed only of hexadecimal value 
# and the last value should be equal to the sum of all previous value modulo 16

# The simplest string that verifies this check is "0"*16

print(16*"0")