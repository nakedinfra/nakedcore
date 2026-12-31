------------------------------------------------------------------------------
--  NakedCore VirtIO-Net PCI Network Driver                                 --
--  SPARK_Mode => On Contract Specification; TCB DMA Transport Body         --
--  driven by Formally Verified NakedCore.Drivers.Virtio.Split_Ring.        --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package NakedCore.Drivers.Virtio.Net
  with Abstract_State => (NIC_State with External => (Async_Readers, Async_Writers)),
       Initializes    => NIC_State,
       SPARK_Mode     => On
is

   Max_Ethernet_Frame_Bytes : constant := 1_514;
   Zero_Wipe_On_Release     : constant Boolean := True;
   subtype MAC_Index is Positive range 1 .. 6;
   subtype MAC_Bytes is Byte_Array (MAC_Index);

   --  Zero-copy DMA slot ownership token (strict single-owner lifecycle).
   --  Prevents use-after-release, double-submit, and stale-byte overrun.
   type DMA_Slot_Token is record
      Valid     : Boolean := False;
      Slot_Idx  : Natural := 0;
      Frame_Len : Natural := 0;
   end record;

   procedure Discover_And_Initialize
     (MAC_Out : out MAC_Bytes;
      Status  : out Status_Code)
     with Global => (In_Out => NIC_State);

   function Is_Ready return Boolean
     with Volatile_Function,
          Global => NIC_State;

   --  Zero-copy RX lifecycle: Acquire_RX_Slot -> Read_RX_Slot -> Release_RX_Slot.
   --  The DMA descriptor stays pinned to the CPU until Release_RX_Slot runs,
   --  eliminating NIC-vs-CPU overwrite races (TOCTOU).
   procedure Acquire_RX_Slot
     (Tok      : out DMA_Slot_Token;
      Received : out Boolean)
     with Global => (In_Out => NIC_State),
          Post   => (if not Received
                     then not Tok.Valid and then Tok.Frame_Len = 0
                     else Tok.Valid and then Tok.Frame_Len <= Max_Ethernet_Frame_Bytes);

   procedure Read_RX_Slot
     (Tok     : DMA_Slot_Token;
      Offset  : Positive;
      Count   : Natural;
      Out_Buf : out Byte_Array;
      Status  : out Status_Code)
     with Global => NIC_State,
          Pre    => Out_Buf'Length >= Count
                    and then Count <= Max_Ethernet_Frame_Bytes;

   procedure Release_RX_Slot
     (Tok : in out DMA_Slot_Token)
     with Global => (In_Out => NIC_State),
          Post   => not Tok.Valid and then Tok.Frame_Len = 0;

   --  Zero-copy TX lifecycle: Acquire_TX_Slot -> Write_TX_Slot -> Submit_TX_Slot.
   --  Writes directly into the DMA ring buffer past the VirtIO header and
   --  enforces strict frame bounds + <60B zero-padding before DMA doorbell.
   procedure Acquire_TX_Slot
     (Tok    : out DMA_Slot_Token;
      Status : out Status_Code)
     with Global => (In_Out => NIC_State),
          Post   => (if Status = Status_OK then Tok.Valid else not Tok.Valid);

   procedure Write_TX_Slot
     (Tok    : in out DMA_Slot_Token;
      Offset : Positive;
      Data   : Byte_Array;
      Status : out Status_Code)
     with Global => (In_Out => NIC_State);

   procedure Submit_TX_Slot
     (Tok    : in out DMA_Slot_Token;
      Status : out Status_Code)
     with Global => (In_Out => NIC_State),
          Post   => not Tok.Valid and then Tok.Frame_Len = 0;

   procedure Poll_Receive
     (Frame_Buf : out Byte_Array;
      Frame_Len : out Natural;
      Received  : out Boolean)
     with Global => (In_Out => NIC_State),
          Pre    => Frame_Buf'First = 1
                    and then Frame_Buf'Last >= Max_Ethernet_Frame_Bytes,
          Post   => Frame_Len <= Max_Ethernet_Frame_Bytes
                    and then (if not Received then Frame_Len = 0);

   procedure Transmit
     (Frame_Buf : Byte_Array;
      Frame_Len : Positive;
      Status    : out Status_Code)
     with Global => (In_Out => NIC_State),
          Pre    => Frame_Len <= Frame_Buf'Length
                    and then Frame_Len <= Max_Ethernet_Frame_Bytes;

end NakedCore.Drivers.Virtio.Net;
