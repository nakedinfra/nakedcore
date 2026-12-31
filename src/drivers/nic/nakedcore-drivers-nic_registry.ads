------------------------------------------------------------------------------
--  NakedCore PCI NIC Driver Registry & Auto-Selector                       --
--  100% Pure, SPARK_Mode => On, Zero Hardware / Zero Heap / Zero Globals.  --
--                                                                          --
--  Matches PCI (Vendor_ID, Device_ID) pairs against known NIC families in  --
--  priority order so build-time driver modules stay cleanly decoupled from --
--  NakedCore. Only drivers with real working implementations set           --
--  Implemented => True.                                                    --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package NakedCore.Drivers.NIC_Registry
  with Pure, SPARK_Mode => On
is

   type NIC_Driver_Kind is
     (Driver_None,
      Driver_Intel_Ixgbe,
      Driver_Intel_I40e,
      Driver_Intel_Igc,
      Driver_Intel_Igb,
      Driver_Intel_E1000,
      Driver_Realtek_R8169,
      Driver_VirtIO_Net,
      Driver_AWS_ENA,
      Driver_Mellanox_Mlx5);

   type NIC_Match is record
      Kind          : NIC_Driver_Kind := Driver_None;
      Priority      : Natural         := Natural'Last;
      Max_HW_Queues : Positive        := 1;
      Implemented   : Boolean         := False;
   end record;

   type NIC_PCI_Candidate is record
      Vendor_ID : Word_16 := 0;
      Device_ID : Word_16 := 0;
      Link_Up   : Boolean := False;
   end record;

   type NIC_Candidate_Array is array (Positive range <>) of NIC_PCI_Candidate;

   --  Look up a single PCI (Vendor_ID, Device_ID) pair.
   function Lookup_NIC
     (Vendor_ID : Word_16;
      Device_ID : Word_16) return NIC_Match;

   --  Short ASCII name for boot logs / diagnostics.
   function Driver_Name (Kind : NIC_Driver_Kind) return String;

   --  Select the best NIC from a scanned PCI candidate list.
   --  Prefers implemented drivers first, then Link_Up, then lowest Priority.
   --  If no implemented driver matches, Found = False and Match still reports
   --  the best recognized hardware (if any) for honest boot diagnostics.
   procedure Select_Best_NIC
     (Candidates : NIC_Candidate_Array;
      Selected   : out Natural;
      Match      : out NIC_Match;
      Found      : out Boolean)
     with Pre  => Candidates'First = 1,
          Post => (if Found
                   then Selected >= 1
                        and then Selected <= Candidates'Length
                        and then Match.Implemented
                        and then Match.Kind /= Driver_None
                   else Selected = 0);

end NakedCore.Drivers.NIC_Registry;
