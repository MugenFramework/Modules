#ifndef BEACON_H
#define BEACON_H

/* Output callback types */
#define CALLBACK_OUTPUT      0x00
#define CALLBACK_ERROR       0x0d

/* Arg parser - matches Tengu's datap struct in bof.c */
typedef struct {
    char* original;
    char* buffer;
    int   length;
    int   size;
} datap;

typedef struct {
    char* output;
    int   length;
    int   allocated;
} formatp;

/*
 * BeaconAPI declarations - resolved at runtime by Tengu's ELF BOF loader.
 * All these symbols are in bof.c's k_beacon_api[] table.
 */

void  BeaconDataParse(datap* parser, char* buffer, int size);
int   BeaconDataInt(datap* parser);
short BeaconDataShort(datap* parser);
int   BeaconDataLength(datap* parser);
char* BeaconDataExtract(datap* parser, int* size);

void  BeaconOutput(int type, char* data, int len);
void  BeaconPrintf(int type, const char* fmt, ...);

void  BeaconFormatAlloc(formatp* format, int maxsz);
void  BeaconFormatFree(formatp* format);
void  BeaconFormatReset(formatp* format);
void  BeaconFormatAppend(formatp* format, char* text, int len);
void  BeaconFormatPrintf(formatp* format, const char* fmt, ...);
void  BeaconFormatToOutput(int type, formatp* format);
char* BeaconFormatOriginalPtr(formatp* format);

int   BeaconIsAdmin(void);

#endif /* BEACON_H */
